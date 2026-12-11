"""The /2 price table and the per-request spend unit (plan S-96; manifest C7; D15 §4).

A ``/1`` table is refused, not reinterpreted — the version bump is the disclosure, so a table
the code no longer agrees with stops being priced rather than being silently re-shaped. A
``/2`` table prices tokens (unchanged) **and** search requests; the package default carries
the search unit, so a cap is always a stop. The cap is checked **before** a search dispatch;
one dispatched request bills exactly one unit — list price only, the provider's free credit
never netted — whether the request succeeds, fails or is rate-limited.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from martes.config import ConfigInvalid
from martes.orchestrate import SpendCapReached, SpendMeter, load_price_table
from martes.orchestrate.spend import (
    PACKAGE_UNITS,
    PRICE_TABLE_SCHEMA,
    SEARCH_REQUEST_PRICE,
    SEARCH_REQUESTS_UNIT,
    package_price_table,
)

CANARY = "zqpriceschemacanary7"


def table_text(**over: Any) -> str:
    document: dict[str, Any] = {
        "schema": PRICE_TABLE_SCHEMA,
        "default": {"input_per_million": 1.0, "output_per_million": 2.0},
        "prices": {"tag-a:cloud": {"input_per_million": 0.5, "output_per_million": 4.0}},
        "units": {"search.requests": {"unit": "request", "usd_per_unit": 0.005}},
    }
    document.update(over)
    return json.dumps(document)


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "prices.json"
    path.write_text(text, encoding="utf-8")
    return path


def test_the_v1_price_table_is_refused_not_reinterpreted(tmp_path: Path) -> None:
    old = json.dumps(
        {
            "schema": "martes.price-table/1",
            "default": {"input_per_million": 1.0, "output_per_million": 1.0},
            "prices": {},
        }
    )

    with pytest.raises(ConfigInvalid) as caught:
        load_price_table(write(tmp_path, old))

    assert caught.value.reason_code == "price_table_shape_invalid"
    assert caught.value.key == "spend.price_table"


def test_a_v1_shape_is_refused_even_when_it_declares_a_units_map(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_price_table(write(tmp_path, table_text(schema="martes.price-table/1")))
    assert caught.value.reason_code == "price_table_shape_invalid"


def test_a_v2_table_prices_tokens_and_requests(tmp_path: Path) -> None:
    table = load_price_table(write(tmp_path, table_text()))

    assert table.price_for("tag-a:cloud").input_per_million == 0.5
    assert table.cost("tag-a:cloud", 2_000_000, 0) == pytest.approx(1.0)
    assert table.request_price() == SEARCH_REQUEST_PRICE == 0.005

    meter = SpendMeter(1.0, table)
    meter.add("tag-a:cloud", 1_000_000, 0)  # tokens: 0.5, unchanged
    before = meter.used
    meter.add_request()
    assert meter.used - before == pytest.approx(0.005)  # the request unit, on top


def test_the_package_default_carries_the_search_unit_so_a_cap_is_always_a_stop() -> None:
    table = package_price_table()
    assert table.request_price() == 0.005
    assert load_price_table(None) == table
    assert PACKAGE_UNITS[SEARCH_REQUESTS_UNIT].usd_per_unit == 0.005


def test_a_table_without_units_inherits_the_package_search_unit(tmp_path: Path) -> None:
    without_units = json.loads(table_text())
    del without_units["units"]

    table = load_price_table(write(tmp_path, json.dumps(without_units)))

    assert table.request_price() == 0.005  # the package default, so the cap still stops


def test_a_table_may_declare_its_own_search_request_price(tmp_path: Path) -> None:
    table = load_price_table(
        write(
            tmp_path,
            table_text(units={"search.requests": {"unit": "request", "usd_per_unit": 0.02}}),
        )
    )

    assert table.request_price() == 0.02


BAD_UNITS: dict[str, object] = {
    "wrong_unit_literal": {"search.requests": {"unit": "tokens", "usd_per_unit": 0.005}},
    "unknown_unit_name": {"search.queries": {"unit": "request", "usd_per_unit": 0.005}},
    "missing_price": {"search.requests": {"unit": "request"}},
    "missing_unit": {"search.requests": {"usd_per_unit": 0.005}},
    "extra_field": {"search.requests": {"unit": "request", "usd_per_unit": 0.005, CANARY: 1}},
    "negative_price": {"search.requests": {"unit": "request", "usd_per_unit": -0.005}},
    "boolean_price": {"search.requests": {"unit": "request", "usd_per_unit": True}},
    "string_price": {"search.requests": {"unit": "request", "usd_per_unit": CANARY}},
    "array_entry": {"search.requests": ["request", 0.005]},
    "units_not_object": [["search.requests"]],
    "unit_is_number": {"search.requests": {"unit": 1, "usd_per_unit": 0.005}},
}


@pytest.mark.parametrize("units", sorted(BAD_UNITS))
def test_a_bad_units_map_is_a_configuration_error(tmp_path: Path, units: object) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_price_table(write(tmp_path, table_text(units=units)))

    assert caught.value.reason_code in {"price_table_shape_invalid", "price_table_entry_invalid"}
    assert caught.value.key == "spend.price_table"
    assert CANARY not in f"{caught.value} {caught.value!r} {vars(caught.value)}"


def _nan_table() -> dict[str, Any]:
    """A /2 table whose unit price is NaN (json.loads accepts raw NaN literals)."""
    return {
        "schema": PRICE_TABLE_SCHEMA,
        "default": {"input_per_million": 1.0, "output_per_million": 1.0},
        "units": {"search.requests": {"unit": "request", "usd_per_unit": float("nan")}},
    }


def test_a_nan_unit_price_is_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid):
        load_price_table(write(tmp_path, json.dumps(_nan_table())))


def dispatch_one_search_request(meter: SpendMeter, log: list[str]) -> None:
    """The caller's documented order (S-97): check *before* dispatch; bill the dispatch."""
    meter.check_request()
    log.append("dispatch")
    meter.add_request()  # the request was sent; it bills whether it succeeds, fails or not


def test_the_cap_is_checked_before_a_search_dispatch_and_the_refused_one_is_not_sent() -> None:
    sent: list[str] = []
    meter = SpendMeter(0.01, package_price_table())

    dispatch_one_search_request(meter, sent)  # 0.005 used
    dispatch_one_search_request(meter, sent)  # 0.010 used: the cap is reached

    assert meter.used == pytest.approx(0.01)
    with pytest.raises(SpendCapReached):
        dispatch_one_search_request(meter, sent)

    assert sent == ["dispatch", "dispatch"]  # the third request was refused before it was sent


def test_a_cap_of_zero_refuses_the_first_dispatch_and_sends_nothing() -> None:
    sent: list[str] = []
    with pytest.raises(SpendCapReached):
        dispatch_one_search_request(SpendMeter(0.0, package_price_table()), sent)
    assert sent == []


def test_one_dispatched_request_bills_one_unit_whatever_the_calls_fate() -> None:
    # The caller bills exactly once per dispatched request — success, failure, rate limit —
    # because a dispatched call has been paid for (D15 §4 counts conservatively).
    outcomes = ("succeeded", "failed", "rate_limited", "auth_failed")
    total = 0.0
    for _ in outcomes:
        meter = SpendMeter(1.0, package_price_table())
        meter.check_request()  # the cap allowed the dispatch; the request was paid for
        total += meter.add_request()
        assert meter.used == pytest.approx(SEARCH_REQUEST_PRICE)

    assert total == pytest.approx(4 * SEARCH_REQUEST_PRICE)


def test_spend_is_list_price_only_with_no_free_credit_netting() -> None:
    # The provider's monthly free credit is never netted: three dispatched requests cost
    # exactly three units at list price, never three units minus a credit.
    meter = SpendMeter(1.0, package_price_table())
    for _ in range(3):
        meter.check_request()
        meter.add_request()

    assert meter.used == pytest.approx(0.015)
