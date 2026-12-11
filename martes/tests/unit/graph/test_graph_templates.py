"""The shipped SPARQL templates and their manifest: every file pinned, every template parses (D5).

A digest pin that names no file, or a file no manifest entry pins, is the drift the pin exists to
catch. This file asserts set equality both ways, re-derives every digest from the shipped bytes,
and runs every template against a freshly opened store so a syntax error or a projection mistake
(a cross-graph template that does not project ``?g``) fails here rather than at a run.
"""

from __future__ import annotations

import hashlib
import json
from importlib.resources import files
from pathlib import Path

import pytest
from pyoxigraph import Literal, Variable

from martes.graph.errors import TemplateRefused
from martes.graph.store import GraphStore, load_template
from martes.state.datadir import prepare_data_directory

TEMPLATES = Path(str(files("martes.graph") / "templates"))
TEMPLATE_IDS = (
    "provenance_chain",
    "provenance_chain_document",
    "claims_of_publication",
    "triple_count",
    "crop_node",
    "claim_node",
    "publication_graphs",
    "paper_vocabulary_of_publication",
    "paper_term_triples",
    "m4.values_by_property",
    "m4.claims_by_property",
    "m4.claim_by_id",
)
# The cross-graph templates read every publication graph and take no publication id.
CROSS_GRAPH_IDS = (
    "publication_graphs",
    "m4.values_by_property",
    "m4.claims_by_property",
    "m4.claim_by_id",
)
SINGLE_GRAPH_IDS = tuple(name for name in TEMPLATE_IDS if name not in CROSS_GRAPH_IDS)


def _manifest() -> dict[str, object]:
    document = json.loads((TEMPLATES / "manifest.json").read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _entries() -> dict[str, dict[str, str]]:
    templates = _manifest()["templates"]
    assert isinstance(templates, dict)
    return templates


def test_the_manifest_pins_exactly_the_shipped_template_files() -> None:
    shipped = {path.name for path in TEMPLATES.glob("*.rq")}
    pinned = {entry["file"] for entry in _entries().values()}
    assert shipped == pinned
    assert set(_entries()) == set(TEMPLATE_IDS)


def test_every_shipped_template_matches_its_pinned_digest() -> None:
    for template_id, entry in _entries().items():
        raw = (TEMPLATES / entry["file"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"], template_id


def test_every_shipped_template_loads_with_its_derived_class() -> None:
    for template_id in SINGLE_GRAPH_IDS:
        assert load_template(template_id).single_graph is True, template_id
    for template_id in CROSS_GRAPH_IDS:
        assert load_template(template_id).single_graph is False, template_id


def test_every_shipped_template_parses_and_runs_against_an_empty_store(tmp_path: Path) -> None:
    store = GraphStore(prepare_data_directory(tmp_path / "data"))
    for template_id in SINGLE_GRAPH_IDS:
        rows = store.query_template(template_id, publication_id="pub_" + "0" * 32)
        # ``triple_count`` is an aggregate: an empty graph still yields its one row, ``0``.
        assert len(rows) == (1 if template_id == "triple_count" else 0), template_id
    assert store.query_template("publication_graphs") == []
    for template_id, variable, text in (
        ("m4.values_by_property", "property_id", "band_gap"),
        ("m4.claims_by_property", "property_id", "band_gap"),
        ("m4.claim_by_id", "claim_id", "clm_" + "0" * 32),
    ):
        assert store.query_template(template_id, {Variable(variable): Literal(text)}) == []


def test_a_single_graph_template_projects_the_variables_a_caller_may_bind() -> None:
    for template_id in SINGLE_GRAPH_IDS:
        assert "GRAPH ?" not in load_template(template_id).text
    for template_id, variable in (
        ("claims_of_publication", "?publication"),
        ("claims_of_publication", "?claim"),
        ("provenance_chain", "?claim"),
        ("provenance_chain_document", "?claim"),
        ("provenance_chain_document", "?documentId"),
        ("crop_node", "?node"),
        ("claim_node", "?node"),
        ("paper_vocabulary_of_publication", "?term"),
        ("paper_term_triples", "?term"),
    ):
        projection = load_template(template_id).text.split("WHERE", 1)[0]
        assert variable in projection, (template_id, variable)


def test_a_cross_graph_m4_template_projects_its_graph_and_the_variable_a_caller_binds() -> None:
    for template_id, variable in (
        ("m4.values_by_property", "?property_id"),
        ("m4.claims_by_property", "?property_id"),
        ("m4.claim_by_id", "?claim_id"),
    ):
        text = load_template(template_id).text
        projection = text.split("WHERE", 1)[0]
        assert "?g" in projection and variable in projection, (template_id, variable)
        # A caller's value is a substitution, never text: the query holds no literal id.
        assert "clm_" not in text and "band_gap" not in text, template_id


def test_no_shipped_update_template_names_a_publication_iri() -> None:
    """``apply_template`` refuses a publication-scoped static update; no shipped one is such."""
    for template_id, entry in _entries().items():
        if entry["kind"] != "update":
            continue
        text = (TEMPLATES / entry["file"]).read_text(encoding="utf-8")
        assert "martes.invalid/publication" not in text, template_id


def test_a_template_id_with_a_path_component_is_refused(tmp_path: Path) -> None:
    with pytest.raises(TemplateRefused):
        load_template("../manifest.json", directory=tmp_path)
