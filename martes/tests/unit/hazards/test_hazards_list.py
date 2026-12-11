"""The hazard list loader (plan S-44, DoD 8; CP-S0 section 4 rules 1 to 3 and 7).

Every refusal is ``ConfigInvalid``, exit 6, with a fixed reason code and a message that holds
neither the file's path nor any of its content.
"""

from __future__ import annotations

import copy
import hashlib
import json
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from martes.config import KEYS, ConfigInvalid, Entry, Snapshot
from martes.hazard_list import LIST_FILE
from martes.hazards import (
    CITATION_PREFIX,
    HAZARD_CLASSES,
    LIST_PATH_KEY,
    MAX_LIST_BYTES,
    hazard_list_from_config,
    load_hazard_list,
    parse_hazard_list,
)
from martes.registry._elements import ELEMENT_SYMBOLS


def package_bytes() -> bytes:
    return resources.files("martes.hazard_list").joinpath(LIST_FILE).read_bytes()


def package_document() -> dict[str, Any]:
    document: dict[str, Any] = json.loads(package_bytes())
    return document


def write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def refusal_of(raw: bytes, layer: str = "site") -> ConfigInvalid:
    with pytest.raises(ConfigInvalid) as caught:
        parse_hazard_list(raw, layer=layer)
    return caught.value


def refusal_for(document: object) -> str:
    return refusal_of(json.dumps(document).encode()).reason_code


# --- the shipped list ---------------------------------------------------------------------


def test_the_package_list_loads_and_its_hash_is_the_hash_of_its_bytes() -> None:
    hazards = load_hazard_list()
    assert hazards.sha256 == hashlib.sha256(package_bytes()).hexdigest()
    assert hazards.list_version == "1.0.0"
    assert len(hazards.entries) == 29


# Radioactive elements named by a public regulator page (S-37f): NRC Appendix AA for Po, Pm, Cm
# and Cf; the 40 CFR 302.4 radionuclide table for the nine others.
NRC_RADIOLOGICAL = ("Po", "Pm", "Cm", "Cf")
CFR_302_RADIOLOGICAL = ("Np", "Ac", "At", "Bk", "Es", "Fm", "Fr", "Md", "Pa")
NRC_URL = "https://www.nrc.gov/docs/ML2130/ML21300A317.pdf"
CFR_302_URL = "https://www.ecfr.gov/current/title-40/chapter-I/subchapter-J/part-302/section-302.4"


@pytest.mark.parametrize(
    ("elements", "url"), [(NRC_RADIOLOGICAL, NRC_URL), (CFR_302_RADIOLOGICAL, CFR_302_URL)]
)
def test_the_radioactive_elements_added_at_s37f_are_excluded_with_their_regulator_source(
    elements: tuple[str, ...], url: str
) -> None:
    hazards = load_hazard_list()
    for element in elements:
        entry = hazards.entry(f"{element}:radiological_nuclear")
        assert entry is not None, element
        assert (entry.default_mode, entry.source_url) == ("exclude", url)
        assert entry.entry_id in {e.entry_id for e in hazards.entries_for(element)}


def test_no_basis_line_carries_a_digit_and_the_explosive_class_has_no_entry() -> None:
    hazards = load_hazard_list()
    assert not [e.entry_id for e in hazards.entries if any(c.isdigit() for c in e.basis)]
    assert [e for e in hazards.entries if e.class_id == "explosive"] == []
    assert hazards.class_defaults.explosive == "exclude"


def test_the_seven_common_401_15_metals_are_a_disclosed_gap_not_entries() -> None:
    hazards = load_hazard_list()
    for element in ("Sb", "Cr", "Cu", "Ni", "Se", "Ag", "Zn"):
        assert hazards.entries_for(element) == (), element
    description = json.loads(
        resources.files("martes.hazard_list").joinpath("hazard_list.schema.json").read_bytes()
    )["description"]
    for name in ("antimony", "chromium", "copper", "nickel", "selenium", "silver", "zinc"):
        assert name in description
    assert "does not screen explosive compounds" in description


def test_the_schema_describes_site_lockable_as_inert() -> None:
    schema = json.loads(
        resources.files("martes.hazard_list").joinpath("hazard_list.schema.json").read_bytes()
    )
    text = schema["$defs"]["entry"]["properties"]["site_lockable"]["description"]
    assert text.startswith("Inert at M1")


def test_every_shipped_entry_has_a_public_source_a_known_element_and_the_class_default() -> None:
    hazards = load_hazard_list()
    for entry in hazards.entries:
        assert entry.element in ELEMENT_SYMBOLS
        assert entry.class_id in HAZARD_CLASSES
        assert entry.source_url.startswith("https://")
        assert entry.source_title and entry.basis
        assert entry.default_mode == hazards.class_defaults.mode_of(entry.class_id)


def test_entry_and_citation_ids_are_derived_and_resolve() -> None:
    hazards = load_hazard_list()
    lead = hazards.entry("Pb:toxic_agent")
    assert lead is not None
    assert (lead.entry_id, lead.citation_id) == ("Pb:toxic_agent", "cite:Pb:toxic_agent")
    assert hazards.citation("cite:Pb:toxic_agent") is lead
    assert hazards.citation("Pb:toxic_agent") is None
    assert hazards.citation(f"{CITATION_PREFIX}Pb:explosive") is None
    assert hazards.entries_for("Pb") == (lead,)
    assert hazards.entries_for("Si") == ()


def test_the_loader_reads_the_same_bytes_from_a_site_path(tmp_path: Path) -> None:
    site = tmp_path / "site_list.json"
    site.write_bytes(package_bytes())
    assert load_hazard_list(site) == load_hazard_list()


def test_a_site_list_replaces_the_package_list(tmp_path: Path) -> None:
    document = package_document()
    document["entries"] = [e for e in document["entries"] if e["element"] == "Pb"]
    hazards = load_hazard_list(write(tmp_path / "small.json", document))
    assert [e.entry_id for e in hazards.entries] == ["Pb:toxic_agent"]
    assert hazards.sha256 != load_hazard_list().sha256


# --- missing or invalid: exit 6, fails closed ---------------------------------------------


def test_a_missing_list_exits_6(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_hazard_list(tmp_path / "absent.json")
    error = caught.value
    assert (error.exit_code, error.reason_code, error.layer) == (6, "hazard_list_missing", "site")
    assert error.key == LIST_PATH_KEY
    assert "absent" not in str(error) and str(tmp_path) not in str(error)


def test_an_unreadable_list_exits_6(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_hazard_list(tmp_path)
    assert (caught.value.exit_code, caught.value.reason_code) == (6, "hazard_list_unreadable")


def test_an_oversized_list_exits_6(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_LIST_BYTES + 1))
    with pytest.raises(ConfigInvalid) as caught:
        load_hazard_list(big)
    assert (caught.value.exit_code, caught.value.reason_code) == (6, "hazard_list_too_large")


@pytest.mark.parametrize(
    "raw",
    [b"", b"not json", b"\xff\xfe", b"[]", b'{"contract": "martes.hazard_list/1",}', b"null"],
)
def test_a_file_that_is_not_a_json_object_exits_6(raw: bytes) -> None:
    error = refusal_of(raw)
    assert error.exit_code == 6
    assert error.reason_code in {"hazard_list_not_json", "hazard_list_schema"}


def test_a_duplicate_object_key_exits_6() -> None:
    raw = package_bytes().replace(
        b'"list_version"', b'"contract": "martes.hazard_list/1",\n"list_version"', 1
    )
    assert refusal_of(raw).reason_code == "hazard_list_not_json"


def edited(mutate: Any) -> dict[str, Any]:
    document = copy.deepcopy(package_document())
    mutate(document)
    return document


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(contract="martes.hazard_list/2"),
        lambda d: d.update(list_version="one"),
        lambda d: d.update(extra=1),
        lambda d: d.pop("class_defaults"),
        lambda d: d["class_defaults"].update(radiological_nuclear="caveat"),
        lambda d: d["class_defaults"].pop("explosive"),
        lambda d: d["class_defaults"].update(new_class="caveat"),
        lambda d: d["entries"][0].update(compound="PbO"),
        lambda d: d["entries"][0].pop("basis"),
        lambda d: d["entries"][0].pop("site_lockable"),
        lambda d: d["entries"][0].update(class_id="not_a_class"),
        lambda d: d["entries"][0].update(element="Xx"),
        lambda d: d["entries"][0].update(element="lead"),
        lambda d: d["entries"][0].update(source_url="http://example.org/page"),
        lambda d: d["entries"][0].update(source_url="https://a b"),
        lambda d: d["entries"][0].update(source_url="https://example.org/" + "a" * 300),
        lambda d: d["entries"][0].update(source_title=""),
        lambda d: d["entries"][0].update(basis="x" * 201),
        lambda d: d["entries"][0].update(retrieved="2026-02-30"),
        lambda d: d["entries"][0].update(retrieved="29/11/2026"),
        lambda d: d["entries"][0].update(default_mode="ignore"),
        lambda d: d["entries"][0].update(site_lockable="yes"),
        lambda d: d.update(entries=d["entries"] * 17),
    ],
)
def test_a_list_outside_the_closed_schema_exits_6(mutate: Any) -> None:
    assert refusal_for(edited(mutate)) in {"hazard_list_schema", "hazard_list_duplicate_entry"}


def test_a_schema_fault_is_a_schema_refusal() -> None:
    assert refusal_for(edited(lambda d: d["entries"][0].update(compound="PbO"))) == (
        "hazard_list_schema"
    )


def test_a_repeated_element_and_class_exits_6() -> None:
    reason = refusal_for(edited(lambda d: d["entries"].append(copy.deepcopy(d["entries"][0]))))
    assert reason == "hazard_list_duplicate_entry"


def test_a_default_mode_that_differs_from_its_class_default_exits_6() -> None:
    def flip(document: dict[str, Any]) -> None:
        for entry in document["entries"]:
            if entry["class_id"] == "radiological_nuclear":
                entry["default_mode"] = "caveat"
                return

    assert refusal_for(edited(flip)) == "hazard_list_default_mismatch"


def test_a_site_list_refusal_names_the_key_and_layer_and_no_content(tmp_path: Path) -> None:
    document = package_document()
    document["entries"][0]["basis"] = "SENTINEL-CONTENT " + "x" * 300
    with pytest.raises(ConfigInvalid) as caught:
        load_hazard_list(write(tmp_path / "bad_list.json", document))
    message = str(caught.value)
    assert LIST_PATH_KEY in message and "site" in message
    assert "SENTINEL" not in message and "bad_list" not in message
    assert caught.value.__cause__ is None


def test_the_package_layer_is_named_when_no_path_is_given() -> None:
    assert refusal_of(b"{}", layer="package").layer == "package"


# --- the configured path ------------------------------------------------------------------


def snapshot(**values: object) -> Snapshot:
    entries = {key: Entry(key, spec.default, "package") for key, spec in KEYS.items()}
    for key, value in values.items():
        entries[key] = Entry(key, value, "site")  # type: ignore[arg-type]
    return Snapshot(
        entries=MappingProxyType(entries),
        layers_present=("package",),
        policy_hash="0" * 64,
        package_policy_hash="0" * 64,
    )


def test_with_no_configured_path_the_package_list_loads() -> None:
    assert hazard_list_from_config(snapshot()) == load_hazard_list()


def test_a_configured_path_is_the_list_that_loads(tmp_path: Path) -> None:
    document = package_document()
    document["entries"] = document["entries"][:3]
    path = write(tmp_path / "configured.json", document)
    hazards = hazard_list_from_config(snapshot(**{LIST_PATH_KEY: str(path)}))
    assert len(hazards.entries) == 3


def test_a_configured_path_that_is_missing_exits_6(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        hazard_list_from_config(snapshot(**{LIST_PATH_KEY: str(tmp_path / "nope.json")}))
    assert (caught.value.exit_code, caught.value.reason_code) == (6, "hazard_list_missing")
