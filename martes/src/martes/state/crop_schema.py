"""The crop row (``martes.crop/1``; design §B.2; plan S09).

One row per captioned figure (``figure_parent``) or per panel of one (``panel_child``) — D2's
"crop **row**" and D7's "published crops". It is a **new component** at version 1; no other
component's schema is versioned or re-shaped here. The columns are exactly the contract's fifteen
fields, in the contract's order: no column is added, renamed or reordered, so the blessed record
shape stays the one shape.

**No crop row exists without a hash.** ``image_sha256`` is ``NOT NULL`` and pinned to 64 lowercase
hex, and a ``panel_child`` must name a parent that exists (a self-referencing foreign key), so a
child pointing at nothing and a row pointing at no CAS object are both refused by the table rather
than by a caller's memory. ``caption_sha256`` is pinned the same way: the caption text stays in
the markdown and the row carries only its hash.

The geometry columns (``bbox``, ``caption_bbox``) are the contract's four-float boxes stored as
canonical JSON text — SQLite has no array column, and the same idiom serves ``nominated_dois`` in
``brief_schema``. The contract is the one home of the box's shape (four floats, positive area);
the row re-validates into a :class:`martes.contracts.crop.Crop` on read, so a stored box that is
no longer a contract box fails to read rather than being handed on.

``write_crops`` inserts a publication's rows in one transaction, parents before children, and is
an upsert on ``crop_id``: re-running the markdown stage leaves one row per crop.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, Final

from pydantic import ValidationError

from martes.contracts.crop import Crop
from martes.state.database import Database
from martes.state.publication_schema import ensure_publication_schema

__all__ = [
    "CROPS_COMPONENT",
    "CROPS_SCHEMA_VERSION",
    "CROP_COLUMNS",
    "ensure_crop_schema",
    "read_crop",
    "read_crops_for_publication",
    "write_crops",
]

CROPS_COMPONENT: Final = "crops"
# New component, version 1 (S09). A different recorded version raises SchemaMismatch; the state
# layer has no migration path.
CROPS_SCHEMA_VERSION: Final = 1

_SHA256_LENGTH: Final = 64
_PUBLICATION_CHECK: Final = (
    "length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'"
    " AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'"
)
_CROP_CHECK: Final = (
    "length({column}) = 36 AND substr({column}, 1, 4) = 'crp_'"
    " AND substr({column}, 5) NOT GLOB '*[^0-9a-f]*'"
)
_IRI_PREFIX_LENGTH: Final = len("https://martes.invalid/publication/")

# Every column the crop row has, in the contract's order. A schema test pins this set; no column
# is added, renamed or reordered.
CROP_COLUMNS: Final = (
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

_DDL: Final = (
    f"""
    CREATE TABLE crops (
        crop_id TEXT PRIMARY KEY CHECK ({_CROP_CHECK.format(column="crop_id")}),
        publication_id TEXT NOT NULL REFERENCES publications (publication_id)
            CHECK ({_PUBLICATION_CHECK}),
        kind TEXT NOT NULL CHECK (kind IN ('figure_parent', 'panel_child')),
        parent_crop_id TEXT REFERENCES crops (crop_id)
            CHECK (parent_crop_id IS NULL OR ({_CROP_CHECK.format(column="parent_crop_id")})),
        page INTEGER NOT NULL CHECK (page >= 1),
        bbox TEXT NOT NULL CHECK (length(bbox) BETWEEN 5 AND 200),
        caption_sha256 TEXT NOT NULL CHECK (length(caption_sha256) = {_SHA256_LENGTH}
            AND caption_sha256 NOT GLOB '*[^0-9a-f]*'),
        caption_page INTEGER NOT NULL CHECK (caption_page >= 1),
        caption_bbox TEXT NOT NULL CHECK (length(caption_bbox) BETWEEN 5 AND 200),
        image_sha256 TEXT NOT NULL CHECK (length(image_sha256) = {_SHA256_LENGTH}
            AND image_sha256 NOT GLOB '*[^0-9a-f]*'),
        pixel_width INTEGER NOT NULL CHECK (pixel_width >= 1),
        pixel_height INTEGER NOT NULL CHECK (pixel_height >= 1),
        dpi INTEGER NOT NULL CHECK (dpi >= 1),
        detector_version TEXT NOT NULL CHECK (length(detector_version) BETWEEN 10 AND 64
            AND detector_version GLOB 'martes.[a-z]*/[0-9]*'),
        graph_node_id TEXT NOT NULL CHECK (
            length(graph_node_id) = {_IRI_PREFIX_LENGTH + 36 + len("/crop/") + 36}
            AND substr(graph_node_id, 1, {_IRI_PREFIX_LENGTH})
                = 'https://martes.invalid/publication/'
            AND substr(graph_node_id, {_IRI_PREFIX_LENGTH + 37}, {len("/crop/")}) = '/crop/'),
        CHECK ((kind = 'panel_child') = (parent_crop_id IS NOT NULL)),
        CHECK (parent_crop_id IS NULL OR parent_crop_id <> crop_id)
    ) STRICT
    """,
    "CREATE INDEX crops_publication ON crops (publication_id, page)",
)

_INSERT: Final = (
    "INSERT INTO crops (crop_id, publication_id, kind, parent_crop_id, page, bbox,"
    " caption_sha256, caption_page, caption_bbox, image_sha256, pixel_width, pixel_height, dpi,"
    " detector_version, graph_node_id)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (crop_id) DO UPDATE SET"
    " kind = excluded.kind, parent_crop_id = excluded.parent_crop_id, page = excluded.page,"
    " bbox = excluded.bbox, caption_sha256 = excluded.caption_sha256,"
    " caption_page = excluded.caption_page, caption_bbox = excluded.caption_bbox,"
    " image_sha256 = excluded.image_sha256, pixel_width = excluded.pixel_width,"
    " pixel_height = excluded.pixel_height, dpi = excluded.dpi,"
    " detector_version = excluded.detector_version, graph_node_id = excluded.graph_node_id"
)
_SELECT: Final = (
    "SELECT crop_id, publication_id, kind, parent_crop_id, page, bbox, caption_sha256,"
    " caption_page, caption_bbox, image_sha256, pixel_width, pixel_height, dpi,"
    " detector_version, graph_node_id FROM crops"
)


def ensure_crop_schema(database: Database) -> None:
    """Create the crop table if this database has none (idempotent).

    The publication table is created first: every crop row references the publication it belongs
    to.
    """
    ensure_publication_schema(database)
    database.apply_schema(CROPS_COMPONENT, CROPS_SCHEMA_VERSION, _DDL)


def write_crops(database: Database, rows: Sequence[Crop]) -> list[Crop]:
    """Insert or replace a publication's crop rows in one transaction; return them.

    Parents are written before children whatever order they arrive in, so the self-referencing
    foreign key is satisfiable without deferring it. A caller that hands a non-contract row is
    refused: the table keeps ``martes.crop/1`` and nothing else.
    """
    for row in rows:
        if not isinstance(row, Crop):
            raise TypeError("the crops table keeps Crop contracts only")
    ordered = sorted(rows, key=lambda row: row.kind == "panel_child")
    with database.transaction() as conn:
        for row in ordered:
            conn.execute(
                _INSERT,
                (
                    row.crop_id,
                    row.publication_id,
                    row.kind,
                    row.parent_crop_id,
                    row.page,
                    _dump_box(row.bbox),
                    row.caption_sha256,
                    row.caption_page,
                    _dump_box(row.caption_bbox),
                    row.image_sha256,
                    row.pixel_width,
                    row.pixel_height,
                    row.dpi,
                    row.detector_version,
                    row.graph_node_id,
                ),
            )
    return list(rows)


def _dump_box(box: Sequence[float]) -> str:
    """A four-float box as canonical JSON text (the column's one spelling)."""
    return json.dumps([float(value) for value in box], separators=(",", ":"))


def _row_for(values: tuple[Any, ...]) -> Crop:
    """Re-validate a stored row back into its contract (the row is the contract's fields)."""
    (
        crop_id,
        publication_id,
        kind,
        parent_crop_id,
        page,
        bbox,
        caption_sha256,
        caption_page,
        caption_bbox,
        image_sha256,
        pixel_width,
        pixel_height,
        dpi,
        detector_version,
        graph_node_id,
    ) = values
    try:
        return Crop(
            crop_id=crop_id,
            publication_id=publication_id,
            kind=kind,  # the table CHECK pins the closed set
            parent_crop_id=parent_crop_id,
            page=page,
            bbox=json.loads(str(bbox)),
            caption_sha256=caption_sha256,
            caption_page=caption_page,
            caption_bbox=json.loads(str(caption_bbox)),
            image_sha256=image_sha256,
            pixel_width=pixel_width,
            pixel_height=pixel_height,
            dpi=dpi,
            detector_version=detector_version,
            graph_node_id=graph_node_id,
        )
    except ValidationError:
        raise ValueError("the stored row no longer satisfies martes.crop/1") from None


def read_crop(database: Database, crop_identifier: str) -> Crop | None:
    """One crop row, validated on the way out, or ``None``."""
    rows = database.query(_SELECT + " WHERE crop_id = ?", (crop_identifier,))
    if not rows:
        return None
    return _row_for(rows[0])


def read_crops_for_publication(database: Database, publication_id: str) -> list[Crop]:
    """Every crop row the publication has, parents before their children, in page order."""
    rows = database.query(
        _SELECT + " WHERE publication_id = ? ORDER BY page, kind, crop_id", (publication_id,)
    )
    return [_row_for(values) for values in rows]
