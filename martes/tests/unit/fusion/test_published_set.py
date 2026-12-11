"""The published set: committed and not retracted, fail closed, and an order-free set id.

Every test opens a real SQLite database under ``tmp_path`` with the real publication and
retraction tables. A publication is published only when its row is ``committed`` and no
retraction row names it; a store that cannot be read raises ``StoreUnavailable`` rather than
yielding an empty set.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from martes.contracts.publish import Publication
from martes.fusion.published_set import (
    PublishedPublication,
    compute_published_set_id,
    resolve_published_set,
)
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.errors import StoreUnavailable
from martes.state.publication_schema import write_publication
from martes.state.retraction_schema import ensure_retraction_schema

STAGED = "2026-12-07T10:00:00Z"
COMMITTED = "2026-12-07T10:05:00Z"
LATER = "2026-12-07T10:10:00Z"


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory((tmp_path / "data").resolve()))
    ensure_retraction_schema(db)  # creates the publication table first
    try:
        yield db
    finally:
        db.close()


def publication_id(n: int) -> str:
    return f"pub_{n:032x}"


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def add_publication(
    database: Database,
    n: int,
    state: str,
    *,
    committed_at: str = COMMITTED,
    jsonld: str | None = None,
) -> str:
    """Write one publication row in ``state`` with exactly the facts that state carries."""
    written = state in {"graph_written", "claims_written", "vectors_written", "committed"}
    has_jsonld = state in {"claims_written", "vectors_written", "committed"}
    failed = state in {"failed", "abandoned"}
    row = Publication(
        publication_id=publication_id(n),
        doi=f"10.1234/pub-{n}",
        inbox_job_id=f"inbox:run1:{n}",
        pdf_sha256=digest(f"pdf{n}") if written else None,
        parse_sha256=digest(f"parse{n}") if written else None,
        markdown_sha256=digest(f"md{n}") if written else None,
        jsonld_sha256=(jsonld or digest(f"jsonld{n}")) if has_jsonld else None,
        ontology_version=None,
        graph_iri=f"https://martes.invalid/graph/{n}" if written else None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state=state,  # type: ignore[arg-type]
        failed_stage="parse" if failed else None,
        reason_code="parse_failed" if failed else None,
        staged_at=STAGED,
        committed_at=committed_at if written else None,
    )
    write_publication(database, row)
    return row.publication_id


def retract(database: Database, n: int, state: str = "requested") -> None:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO retraction (retraction_id, publication_id, doi, state, requested_at,"
            " completed_at, pdf_sha256) VALUES (?, ?, ?, ?, ?, ?, NULL)",
            (
                f"rtr_{n}",
                publication_id(n),
                f"10.1234/pub-{n}",
                state,
                LATER,
                LATER if state == "complete" else None,
            ),
        )


def test_of_three_publications_only_the_committed_unretracted_one_is_published(
    database: Database,
) -> None:
    committed = add_publication(database, 1, "committed")
    written = add_publication(database, 2, "graph_written")
    retracted = add_publication(database, 3, "committed")
    retract(database, 3)

    # The graph-written row already carries a commit timestamp: only its state keeps it out.
    assert database.query(
        "SELECT committed_at IS NOT NULL FROM publications WHERE publication_id = ?", (written,)
    ) == [(1,)]
    resolved = resolve_published_set(database)
    assert resolved.publication_ids == frozenset({committed})
    assert written not in resolved.publication_ids
    assert retracted not in resolved.publication_ids


@pytest.mark.parametrize(
    "state", ["staged", "claims_written", "vectors_written", "failed", "abandoned"]
)
def test_a_publication_that_never_reached_committed_is_not_published(
    database: Database, state: str
) -> None:
    add_publication(database, 1, state)
    assert resolve_published_set(database).publication_ids == frozenset()


@pytest.mark.parametrize("state", ["requested", "graph_dropped", "points_deleted", "complete"])
def test_a_retraction_in_any_state_removes_the_publication(database: Database, state: str) -> None:
    add_publication(database, 1, "committed")
    keep = add_publication(database, 2, "committed")
    retract(database, 1, state)
    assert resolve_published_set(database).publication_ids == frozenset({keep})


def test_an_empty_store_resolves_to_an_empty_set_with_a_stable_id(database: Database) -> None:
    resolved = resolve_published_set(database)
    assert resolved.members == ()
    assert resolved.published_set_id == hashlib.sha256(b"[]").hexdigest()


def test_the_set_id_is_the_hash_of_the_sorted_id_commit_and_jsonld_triples(
    database: Database,
) -> None:
    add_publication(database, 2, "committed", committed_at=LATER)
    add_publication(database, 1, "committed")
    resolved = resolve_published_set(database)
    triples = [
        [publication_id(1), COMMITTED, digest("jsonld1")],
        [publication_id(2), LATER, digest("jsonld2")],
    ]
    expected = hashlib.sha256(
        json.dumps(triples, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert resolved.published_set_id == expected
    assert [m.publication_id for m in resolved.members] == [publication_id(1), publication_id(2)]


def test_the_set_id_does_not_depend_on_input_order() -> None:
    members = [
        PublishedPublication(publication_id(n), f"2026-12-07T10:0{n}:00Z", digest(f"j{n}"))
        for n in (1, 2, 3, 4)
    ]
    expected = compute_published_set_id(members)
    for permutation in itertools.permutations(members):
        assert compute_published_set_id(permutation) == expected


def test_the_set_id_moves_with_each_fact_it_covers() -> None:
    base = [
        PublishedPublication(publication_id(1), COMMITTED, digest("j1")),
        PublishedPublication(publication_id(2), COMMITTED, digest("j2")),
    ]
    original = compute_published_set_id(base)
    other_commit = [base[0], PublishedPublication(publication_id(2), LATER, digest("j2"))]
    other_graph = [base[0], PublishedPublication(publication_id(2), COMMITTED, digest("j3"))]
    assert (
        len({original, *map(compute_published_set_id, (base[:1], other_commit, other_graph))}) == 4
    )


def test_a_retraction_changes_the_resolved_set_id(database: Database) -> None:
    add_publication(database, 1, "committed")
    add_publication(database, 2, "committed")
    before = resolve_published_set(database)
    retract(database, 2)
    after = resolve_published_set(database)
    assert before.published_set_id != after.published_set_id
    assert after.published_set_id == compute_published_set_id(before.members[:1])


def test_a_publication_cannot_appear_twice_in_a_set() -> None:
    member = PublishedPublication(publication_id(1), COMMITTED, digest("j1"))
    with pytest.raises(ValueError):
        compute_published_set_id([member, member])


# ---- fail closed ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("table", "store"), [("publications", "publish"), ("retraction", "retraction")]
)
def test_a_table_that_cannot_be_read_is_store_unavailable_not_an_empty_set(
    database: Database, table: str, store: str
) -> None:
    add_publication(database, 1, "committed")
    assert resolve_published_set(database).publication_ids  # the fault below is the only change
    with database.transaction() as conn:
        conn.execute(f"DROP TABLE {table}")  # noqa: S608 -- a fixed literal from the parameters
    with pytest.raises(StoreUnavailable) as caught:
        resolve_published_set(database)
    assert caught.value.store == store
    assert caught.value.reason_code == "store_unavailable"


def test_a_closed_connection_is_store_unavailable(database: Database) -> None:
    add_publication(database, 1, "committed")
    database.close()
    with pytest.raises(StoreUnavailable) as caught:
        resolve_published_set(database)
    assert caught.value.store == "publish"


def test_a_committed_row_without_its_commit_facts_is_store_unavailable(database: Database) -> None:
    """A row the table's own contract forbids must not shrink the set silently."""
    add_publication(database, 1, "committed")
    with database.transaction() as conn:
        conn.execute("UPDATE publications SET jsonld_sha256 = NULL")
    with pytest.raises(StoreUnavailable) as caught:
        resolve_published_set(database)
    assert caught.value.store == "publish"
