"""C-18 terminology maps (plan S-46, S-38, NQ-4): a registered name or an absolute path, a closed
key set, closed errors. Offline: the only files read are the packaged map and ``tmp_path`` files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from martes.config import ConfigInvalid
from martes.registry import package_registry
from martes.render import Terminology, load_terminology, packaged_names
from martes.render.terminology import DEFAULT_LABELS, MAX_FILE_BYTES, SCHEMA_ID, valid_keys

MARKER = "ZZSECRETMARKER"


def write_map(tmp_path: Path, terms: Any, **extra: Any) -> str:
    path = tmp_path / "terms.json"
    path.write_text(json.dumps({"schema": SCHEMA_ID, "terms": terms, **extra}), encoding="utf-8")
    return str(path)


def refused(value: str | None, layer: str = "scientist") -> ConfigInvalid:
    with pytest.raises(ConfigInvalid) as caught:
        load_terminology(value, layer=layer)
    return caught.value


def test_the_packaged_map_is_registered_and_every_key_in_it_is_in_the_closed_set() -> None:
    assert "plain_language" in packaged_names()
    loaded = load_terminology("plain_language", layer="per_query")
    assert (loaded.name, loaded.source) == ("plain_language", "name")
    assert loaded.sha256 and len(loaded.sha256) == 64
    assert loaded.terms and set(loaded.terms) <= valid_keys()
    assert loaded.label("status.observed") == "found in a database"


def test_with_no_map_the_default_words_are_used_and_cover_every_registry_property() -> None:
    default = load_terminology(None)
    assert (default.name, default.source, default.sha256) == (None, "default", None)
    for p in package_registry().properties:
        assert default.label(f"property.{p.id}") == p.title
    assert default.label("status.observed") == "observed"
    assert default.label("not.a.key") == "key"  # the tail of an unknown key, never a lookup error
    assert default.label("not.a.key", "x") == "x"
    assert set(DEFAULT_LABELS) == valid_keys()


def test_a_name_that_is_not_registered_is_a_configuration_error_with_no_value_in_it() -> None:
    error = refused("nosuchmap" + MARKER.lower())
    assert (error.key, error.reason_code, error.layer) == (
        "output.terminology_map",
        "terminology_unknown",
        "scientist",
    )
    assert MARKER.lower() not in str(error) + repr(error)
    assert error.exit_code == 6
    assert refused("x", layer="per_query").layer == "per_query"


@pytest.mark.parametrize("value", ["relative/path.json", "../x.json", "Plain", "a b", "", "5"])
def test_a_value_that_is_neither_a_name_nor_an_absolute_path_is_refused(value: str) -> None:
    assert refused(value).reason_code in {"value_invalid", "terminology_unknown"}


def test_a_path_map_from_the_site_or_scientist_layer_loads(tmp_path: Path) -> None:
    path = write_map(tmp_path, {"status.observed": "seen", "property.band_gap": "gap"})
    loaded = load_terminology(path, layer="site")
    assert (loaded.name, loaded.source) == (None, "path")
    assert loaded.label("status.observed") == "seen" and loaded.label("property.band_gap") == "gap"
    # A key the file leaves out keeps its default word.
    assert loaded.label("status.missing") == "missing"
    assert loaded.sha256 and isinstance(loaded, Terminology)


@pytest.mark.parametrize(
    ("document", "code"),
    [
        ({"schema": "martes.terminology/2", "terms": {}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": [], "x": 1}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": []}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"status.nope": "x"}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"output.style": "x"}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"status.observed": 5}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"status.observed": ""}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"status.observed": "x" * 81}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"status.observed": "a\x1bb"}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"status.observed": "a\nb"}}, "terminology_invalid"),
        ({"schema": SCHEMA_ID, "terms": {"status.observed": "a\u0085b"}}, "terminology_invalid"),
        (["not", "an", "object"], "terminology_invalid"),
    ],
)
def test_a_map_that_breaks_the_format_is_refused_without_quoting_it(
    tmp_path: Path, document: Any, code: str
) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    error = refused(str(path))
    assert error.reason_code == code and error.key == "output.terminology_map"


def test_a_map_with_too_many_terms_is_refused(tmp_path: Path) -> None:
    many = {f"status.k{i}": "x" for i in range(300)}
    assert refused(write_map(tmp_path, many)).reason_code == "terminology_invalid"


def test_a_file_that_is_missing_unreadable_oversized_or_not_a_file_is_refused(
    tmp_path: Path,
) -> None:
    assert refused(str(tmp_path / "absent.json")).reason_code == "terminology_unreadable"
    assert refused(str(tmp_path)).reason_code == "terminology_unreadable"  # a directory
    junk = tmp_path / "junk.json"
    junk.write_text("{" + MARKER, encoding="utf-8")
    error = refused(str(junk))
    assert error.reason_code == "terminology_unreadable"
    assert MARKER not in str(error) + repr(error) and error.__cause__ is None
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe\x00")
    assert refused(str(binary)).reason_code == "terminology_unreadable"
    big = tmp_path / "big.json"
    big.write_text(" " * (MAX_FILE_BYTES + 1), encoding="utf-8")
    assert refused(str(big)).reason_code == "terminology_unreadable"


def test_the_map_cannot_change_which_keys_exist() -> None:
    # Only labels move: there is no key for order, membership, a number or a hash.
    assert all(
        key.split(".")[0]
        in {"property", "status", "confidence", "completeness", "hazard", "caveat", "exclusion"}
        for key in valid_keys()
    )
