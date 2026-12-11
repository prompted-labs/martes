"""The ``crops`` state component: its designed columns and the integrity the table must hold (S09).

The table is the second half of "no crop row exists without a hash": the contract refuses the row
first, and this table refuses a raw row that got past it. The tests below insert raw rows on
purpose, because a check that is only ever reached through the contract is not a table check.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.crop import Crop
from martes.contracts.publish import Publication
from martes.state.crop_schema import (
    CROP_COLUMNS,
    CROPS_COMPONENT,
    CROPS_SCHEMA_VERSION,
    ensure_crop_schema,
    read_crop,
    read_crops_for_publication,
    write_crops,
)
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.errors import SchemaMismatch
from martes.state.publication_schema import PUBLICATIONS_SCHEMA_VERSION, write_publication

PUBLICATION = "pub_" + "a" * 32
OTHER_PUBLICATION = "pub_" + "b" * 32
PARENT_ID = "crp_" + "1" * 32
CHILD_ID = "crp_" + "2" * 32
STAGED_AT = "2026-12-07T10:00:00Z"


def make_publication(publication_id: str = PUBLICATION) -> Publication:
    return Publication(
        publication_id=publication_id,
        doi="10.1234/example",
        inbox_job_id="inbox:run1:1",
        pdf_sha256=None,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at=STAGED_AT,
        committed_at=None,
    )


def make_crop(
    *,
    crop_id: str = PARENT_ID,
    kind: str = "figure_parent",
    parent: str | None = None,
    publication_id: str = PUBLICATION,
) -> Crop:
    return Crop(
        crop_id=crop_id,
        publication_id=publication_id,
        kind=kind,  # type: ignore[arg-type]
        parent_crop_id=parent,
        page=2,
        bbox=[60.0, 150.0, 530.0, 390.0],
        caption_sha256="3" * 64,
        caption_page=2,
        caption_bbox=[72.0, 400.0, 520.0, 412.0],
        image_sha256="4" * 64,
        pixel_width=1410,
        pixel_height=720,
        dpi=216,
        detector_version="martes.crop/1",
        graph_node_id=f"https://martes.invalid/publication/{publication_id}/crop/{crop_id}",
    )


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_crop_schema(db)
    write_publication(db, make_publication())
    write_publication(db, make_publication(OTHER_PUBLICATION))
    try:
        yield db
    finally:
        db.close()


def test_the_component_creates_at_version_1_and_is_idempotent(database: Database) -> None:
    rows = database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('crops', 'publications') ORDER BY component"
    )
    # S63 moved publications 1 -> 2; V2 moved it to 3 with the vocabulary stats; crops stays at 1.
    assert rows == [("crops", CROPS_SCHEMA_VERSION), ("publications", PUBLICATIONS_SCHEMA_VERSION)]
    ensure_crop_schema(database)  # idempotent
    with pytest.raises(SchemaMismatch):
        database.apply_schema(CROPS_COMPONENT, 2, ())


def test_the_columns_are_the_contracts_fifteen_in_order(database: Database) -> None:
    columns = tuple(row[1] for row in database.query("PRAGMA table_info(crops)"))
    assert columns == CROP_COLUMNS
    assert columns == (
        "crop_id",
        "publication_id",
        "kind",
        "parent_crop_id",
        "page",
        "bbox",
        "caption_sha256",
        "caption_page",
        "caption_bbox",
        "image_sha256",
        "pixel_width",
        "pixel_height",
        "dpi",
        "detector_version",
        "graph_node_id",
    )


def test_a_parent_and_a_child_round_trip_and_an_upsert_leaves_one_row(database: Database) -> None:
    parent = make_crop()
    child = make_crop(crop_id=CHILD_ID, kind="panel_child", parent=PARENT_ID)
    write_crops(database, [parent, child])
    write_crops(database, [parent, child])  # idempotent
    assert database.query("SELECT count(*) FROM crops") == [(2,)]
    assert read_crop(database, PARENT_ID) == parent
    assert read_crop(database, CHILD_ID) == child
    assert read_crops_for_publication(database, PUBLICATION) == [parent, child]


def test_a_child_is_written_after_its_parent_whatever_order_it_arrives_in(
    database: Database,
) -> None:
    parent = make_crop()
    child = make_crop(crop_id=CHILD_ID, kind="panel_child", parent=PARENT_ID)
    write_crops(database, [child, parent])  # child first: the writer orders them
    assert read_crop(database, CHILD_ID) == child


def test_a_child_whose_parent_is_absent_is_refused(database: Database) -> None:
    orphan = make_crop(crop_id=CHILD_ID, kind="panel_child", parent=PARENT_ID)
    with pytest.raises(sqlite3.IntegrityError):
        write_crops(database, [orphan])
    assert read_crop(database, CHILD_ID) is None


def test_a_crop_row_requires_its_publication(database: Database) -> None:
    orphan = make_crop(publication_id="pub_" + "f" * 32)
    assert orphan.graph_node_id.startswith("https://martes.invalid/publication/pub_")
    with pytest.raises(sqlite3.IntegrityError):
        write_crops(database, [orphan])


def test_write_crops_refuses_a_non_contract_row(database: Database) -> None:
    with pytest.raises(TypeError):
        write_crops(database, [object()])  # type: ignore[list-item]


def _insert_raw(database: Database, **over: Any) -> None:
    values: dict[str, Any] = {
        "crop_id": PARENT_ID,
        "publication_id": PUBLICATION,
        "kind": "figure_parent",
        "parent_crop_id": None,
        "page": 2,
        "bbox": "[60.0,150.0,530.0,390.0]",
        "caption_sha256": "3" * 64,
        "caption_page": 2,
        "caption_bbox": "[72.0,400.0,520.0,412.0]",
        "image_sha256": "4" * 64,
        "pixel_width": 1410,
        "pixel_height": 720,
        "dpi": 216,
        "detector_version": "martes.crop/1",
        "graph_node_id": f"https://martes.invalid/publication/{PUBLICATION}/crop/{PARENT_ID}",
    }
    values.update(over)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO crops (crop_id, publication_id, kind, parent_crop_id, page, bbox,"
            " caption_sha256, caption_page, caption_bbox, image_sha256, pixel_width,"
            " pixel_height, dpi, detector_version, graph_node_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                values["crop_id"],
                values["publication_id"],
                values["kind"],
                values["parent_crop_id"],
                values["page"],
                values["bbox"],
                values["caption_sha256"],
                values["caption_page"],
                values["caption_bbox"],
                values["image_sha256"],
                values["pixel_width"],
                values["pixel_height"],
                values["dpi"],
                values["detector_version"],
                values["graph_node_id"],
            ),
        )


def test_the_table_keeps_the_blessed_shapes(database: Database) -> None:
    for bad in (
        {"kind": "figure"},  # not a closed kind
        {"kind": "panel_child", "parent_crop_id": None},  # a child names its parent
        {"parent_crop_id": PARENT_ID},  # a parent names none
        {"parent_crop_id": PARENT_ID, "kind": "panel_child"},  # a crop is not its own parent
        {"image_sha256": ""},  # no row without a hash
        {"image_sha256": "A" * 64},  # lowercase hex only
        {"caption_sha256": "z" * 64},
        {"page": 0},
        {"pixel_width": 0},
        {"pixel_height": 0},
        {"dpi": 0},
        {"detector_version": "not-a-contract-ref"},
    ):
        with pytest.raises(sqlite3.IntegrityError):
            _insert_raw(database, **bad)
    assert database.query("SELECT count(*) FROM crops") == [(0,)]


def test_a_stored_box_that_is_no_longer_a_contract_box_fails_to_read(database: Database) -> None:
    _insert_raw(database, bbox="[0.0,0.0,0.0,0.0]")  # zero area: the contract refuses it
    with pytest.raises(ValueError):
        read_crop(database, PARENT_ID)


def test_a_parent_and_child_may_carry_different_hashes(database: Database) -> None:
    parent = make_crop()
    child = make_crop(crop_id=CHILD_ID, kind="panel_child", parent=PARENT_ID)
    child = child.model_copy(update={"image_sha256": "5" * 64})
    write_crops(database, [parent, child])
    assert read_crop(database, CHILD_ID) == child
    assert read_crop(database, CHILD_ID) is not None
    assert read_crop(database, CHILD_ID).image_sha256 != parent.image_sha256  # type: ignore[union-attr]
