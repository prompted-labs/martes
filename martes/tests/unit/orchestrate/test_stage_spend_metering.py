"""The spend meter, its per-stage split and the cap (plan S19; design §B.9.5).

Two behaviours are falsified here, and each is asserted on something stronger than a message:

* **A cap crossing is a stop before the call is sent, not an overrun.** A scripted call ledger
  records every call the fake pipeline actually sent; after the crossing the ledger does not
  grow. The refused call is therefore provably unsent, not merely reported as refused.
* **A local embedding call bills nothing.** The price table would charge a million tokens at the
  package price; an ``embed`` metered call still counts exactly ``$0``, and the ``stage_spend``
  table refuses a stored embedding row whose ``usd`` is non-zero.

The meter's own entries are also the table's rows' metered subset: the dollars an entry carries
are the call's cost, so the entries sum to the meter's total exactly (one call, two records), and
a row built from the entry round-trips through the table. ``sum(...) == used`` is asserted here
at the **meter** level only; the result document's identity is the wire pass's (S28).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.publish import Publication
from martes.contracts.stage import StageName
from martes.orchestrate.errors import SpendCapReached
from martes.orchestrate.spend import SpendMeter, package_price_table
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.errors import SchemaMismatch
from martes.state.publication_schema import write_publication
from martes.state.stage_spend_schema import (
    STAGE_SPEND_COLUMNS,
    STAGE_SPEND_COMPONENT,
    STAGE_SPEND_SCHEMA_VERSION,
    StageSpendRow,
    ensure_stage_spend_schema,
    read_stage_spend,
    write_stage_spend,
)

PUBLICATION_ID = "pub_" + "a" * 32
STAGED_AT = "2026-12-07T10:00:00Z"
CREATED_AT = "2026-12-07T10:00:01Z"


def staged_publication() -> Publication:
    """A ``martes.publish/1`` row in its first state; the spend row references it."""
    return Publication(
        publication_id=PUBLICATION_ID,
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


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_stage_spend_schema(db)  # creates the publication table first
    write_publication(db, staged_publication())
    try:
        yield db
    finally:
        db.close()


class CallLedger:
    """The fake pipeline's record of the calls it actually sent (never the refused one)."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []


def place_call(
    meter: SpendMeter,
    ledger: CallLedger,
    *,
    stage: StageName,
    tag: str,
    tokens: tuple[int, int],
) -> None:
    """The documented order: check the cap **before** the call; then send; then bill.

    A refusal happens at ``check`` and the call is never appended to the ledger, so the test
    asserts on what was sent rather than on the error's text.
    """
    meter.check(stage=stage)
    ledger.sent.append((stage, tag))
    meter.record(tag, tokens[0], tokens[1], stage=stage, call_kind="chat")


# --------------------------------------------------------------------------- the cap


def test_a_crossing_is_refused_before_the_call_is_sent() -> None:
    # 10,000 tokens at $1/M is $0.01 per call; a $0.03 cap admits three calls and refuses the
    # fourth. The ledger proves the fourth was never sent.
    meter = SpendMeter(0.03, package_price_table())
    ledger = CallLedger()

    for _ in range(3):
        place_call(meter, ledger, stage="extract", tag="glm-5.3-flash:cloud", tokens=(10_000, 0))

    with pytest.raises(SpendCapReached) as caught:
        place_call(meter, ledger, stage="extract", tag="glm-5.3-flash:cloud", tokens=(10_000, 0))

    assert caught.value.exit_code == 7
    assert caught.value.reason_code == "spend_cap_reached"
    assert caught.value.stage == "extract"
    assert ledger.sent == [("extract", "glm-5.3-flash:cloud")] * 3  # the fourth was not sent
    assert meter.used == pytest.approx(0.03)


def test_a_cap_of_zero_refuses_the_first_call_and_sends_nothing() -> None:
    meter = SpendMeter(0.0, package_price_table())
    ledger = CallLedger()

    with pytest.raises(SpendCapReached):
        place_call(meter, ledger, stage="transcribe", tag="glm-5.3-flash:cloud", tokens=(1, 1))

    assert ledger.sent == []
    assert meter.entries == ()


# ---------------------------------------------------------------- the per-stage split


def test_the_entries_sum_to_the_meter_exactly_and_split_by_stage() -> None:
    # Costs chosen so a delta-reconstruction would not survive: the entries carry the call's own
    # cost, so their sum is the meter's total bit-for-bit.
    meter = SpendMeter(10.0, package_price_table())

    meter.record("glm-5.3-flash:cloud", 100_000, 0, stage="extract", call_kind="chat")
    meter.record("glm-5.3-flash:cloud", 200_000, 0, stage="claimify", call_kind="chat")
    meter.record("glm-5.3-flash:cloud", 50_000, 0, stage="claimify", call_kind="chat")
    meter.record("glm-5.3-flash:cloud", 10_000, 0, stage="transcribe", call_kind="chat")

    assert sum(entry.usd for entry in meter.entries) == meter.used
    assert meter.used == pytest.approx(0.36)

    totals = {row.stage: row for row in meter.stage_totals()}
    assert set(totals) == {"extract", "claimify", "transcribe"}
    assert [row.stage for row in meter.stage_totals()] == ["transcribe", "extract", "claimify"]
    assert totals["claimify"].calls == 2
    assert totals["claimify"].input_tokens == 250_000
    assert totals["claimify"].usd == pytest.approx(0.25)
    # The per-call entries sum to ``used`` bit-for-bit; the per-stage grouping reorders the
    # additions, so the stage totals agree to float tolerance rather than exactly. (A wire-pass
    # identity that sums the *rows* in billing order is exact; one that sums per-stage
    # aggregates must compare with a tolerance.)
    assert sum(row.usd for row in meter.stage_totals()) == pytest.approx(meter.used)


def test_a_stage_with_no_metered_call_is_absent_not_a_zero_row() -> None:
    meter = SpendMeter(10.0, package_price_table())
    meter.record("glm-5.3-flash:cloud", 1_000, 0, stage="extract", call_kind="chat")

    assert [row.stage for row in meter.stage_totals()] == ["extract"]


def test_an_embedding_call_bills_exactly_zero() -> None:
    # The package table prices a million tokens at one unit; an embed call must still be $0.
    meter = SpendMeter(10.0, package_price_table())

    entry = meter.record("embeddinggemma", 1_000_000, 0, stage="markdown", call_kind="embed")

    assert entry.usd == 0.0
    assert meter.used == 0.0
    assert entry.input_tokens == 1_000_000  # the counts are kept; only the dollars are zero
    assert meter.stage_totals()[0].usd == 0.0


def test_a_negative_token_count_is_refused_at_either_door() -> None:
    meter = SpendMeter(10.0, package_price_table())

    with pytest.raises(ValueError):
        meter.add("glm-5.3-flash:cloud", -1, 0)
    with pytest.raises(ValueError):
        meter.record("glm-5.3-flash:cloud", 0, -1, stage="extract", call_kind="chat")


# --------------------------------------------------------------------------- the table


def test_the_component_creates_at_version_1_and_refuses_another_version(
    database: Database,
) -> None:
    rows = database.query(
        "SELECT component, version FROM schema_versions WHERE component = ?",
        (STAGE_SPEND_COMPONENT,),
    )
    assert rows == [(STAGE_SPEND_COMPONENT, STAGE_SPEND_SCHEMA_VERSION)]

    ensure_stage_spend_schema(database)  # idempotent
    with pytest.raises(SchemaMismatch):
        database.apply_schema(STAGE_SPEND_COMPONENT, STAGE_SPEND_SCHEMA_VERSION + 1, ())


def test_the_columns_are_the_blessed_nine(database: Database) -> None:
    columns = tuple(row[1] for row in database.query("PRAGMA table_info(stage_spend)"))
    assert columns == STAGE_SPEND_COLUMNS


def test_a_metered_row_built_from_an_entry_round_trips(database: Database) -> None:
    meter = SpendMeter(10.0, package_price_table())
    entry = meter.record("glm-5.3-flash:cloud", 12_000, 3_000, stage="extract", call_kind="chat")
    row = StageSpendRow(
        run_id="run1",
        publication_id=PUBLICATION_ID,
        stage=entry.stage,
        call_kind=entry.call_kind,
        model_tag=entry.model_tag,
        input_tokens=entry.input_tokens,
        output_tokens=entry.output_tokens,
        usd=entry.usd,
        created_at=CREATED_AT,
    )

    write_stage_spend(database, [row])

    assert read_stage_spend(database, PUBLICATION_ID) == [row]
    # The stored cost is the meter entry's own cost: the table cannot drift from the meter.
    assert read_stage_spend(database, PUBLICATION_ID)[0].usd == entry.usd == meter.used


def test_an_embedding_row_with_non_zero_usd_is_refused(database: Database) -> None:
    row = StageSpendRow(
        run_id="run1",
        publication_id=PUBLICATION_ID,
        stage="markdown",
        call_kind="embed",
        model_tag="embeddinggemma",
        input_tokens=1_000,
        output_tokens=0,
        usd=0.001,  # the price table would charge it; a local role must not
        created_at=CREATED_AT,
    )

    with pytest.raises(sqlite3.IntegrityError):
        write_stage_spend(database, [row])

    assert read_stage_spend(database, PUBLICATION_ID) == []  # nothing was stored


@pytest.mark.parametrize(
    "over",
    [
        {"usd": -0.001},
        {"stage": "not_a_stage"},
        {"call_kind": "tokens"},
        {"input_tokens": -1},
        {"model_tag": ""},
        {"created_at": "2026-12-07"},
    ],
)
def test_a_row_outside_the_closed_shapes_is_refused(
    database: Database, over: dict[str, Any]
) -> None:
    values: dict[str, Any] = {
        "run_id": "run1",
        "publication_id": PUBLICATION_ID,
        "stage": "extract",
        "call_kind": "chat",
        "model_tag": "glm-5.3-flash:cloud",
        "input_tokens": 1,
        "output_tokens": 0,
        "usd": 0.001,
        "created_at": CREATED_AT,
    }
    values.update(over)

    with pytest.raises(sqlite3.IntegrityError):
        write_stage_spend(database, [StageSpendRow(**values)])

    assert read_stage_spend(database, PUBLICATION_ID) == []


def test_a_row_whose_publication_is_absent_is_refused(database: Database) -> None:
    row = StageSpendRow(
        run_id="run1",
        publication_id="pub_" + "b" * 32,
        stage="extract",
        call_kind="chat",
        model_tag="glm-5.3-flash:cloud",
        input_tokens=1,
        output_tokens=0,
        usd=0.001,
        created_at=CREATED_AT,
    )

    with pytest.raises(sqlite3.IntegrityError):
        write_stage_spend(database, [row])


def test_the_table_keeps_its_own_row_type(database: Database) -> None:
    with pytest.raises(TypeError):
        write_stage_spend(database, [{"run_id": "run1"}])  # type: ignore[list-item]
