"""The spend meter and the site price table (plan S-47; design T-8 cost signals; exit 7).

A cap that cannot be priced must not quietly stop being a cap: a bad price table is a
configuration error (exit 6) with a fixed reason and none of the file's content, and the package
price (one unit per million tokens) keeps the default cap a real stop.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from martes.config import ConfigInvalid
from martes.orchestrate import SpendCapReached, SpendMeter, load_price_table
from martes.orchestrate.settings import TriageSettings
from martes.orchestrate.spend import (
    DEFAULT_PRICE,
    MAX_TABLE_BYTES,
    PRICE_TABLE_SCHEMA,
    Price,
    package_price_table,
)

CANARY = "zqpricecanary9"


def table_text(**over: Any) -> str:
    document: dict[str, Any] = {
        "schema": PRICE_TABLE_SCHEMA,
        "default": {"input_per_million": 1.0, "output_per_million": 2.0},
        "prices": {"tag-a:cloud": {"input_per_million": 0.5, "output_per_million": 4.0}},
    }
    document.update(over)
    return json.dumps(document)


def write(tmp_path: Path, text: str | bytes) -> Path:
    path = tmp_path / "prices.json"
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def test_the_package_price_is_one_unit_per_million_tokens_in_and_out() -> None:
    table = package_price_table()

    assert table.default == DEFAULT_PRICE == Price(1.0, 1.0)
    assert table.cost("any-tag", 500_000, 500_000) == pytest.approx(1.0)
    assert load_price_table(None) == table


def test_a_table_prices_each_listed_tag_and_defaults_the_rest(tmp_path: Path) -> None:
    table = load_price_table(write(tmp_path, table_text()))

    assert table.price_for("tag-a:cloud") == Price(0.5, 4.0)
    assert table.price_for("other:cloud") == Price(1.0, 2.0)
    assert table.cost("tag-a:cloud", 2_000_000, 500_000) == pytest.approx(3.0)


def test_the_prices_list_may_be_absent_or_empty(tmp_path: Path) -> None:
    only_default = json.loads(table_text())
    del only_default["prices"]

    assert load_price_table(write(tmp_path, json.dumps(only_default))).by_tag == {}
    assert load_price_table(write(tmp_path, table_text(prices={}))).by_tag == {}


BAD: dict[str, tuple[str | bytes, str]] = {
    "not_json": ("{", "price_table_not_json"),
    "not_utf8": (b"\xff\xfe", "price_table_not_json"),
    "duplicate_key": (
        '{"schema":"' + PRICE_TABLE_SCHEMA + '","schema":"x"}',
        "price_table_not_json",
    ),
    "array": ("[]", "price_table_shape_invalid"),
    # S-96: martes.price-table/2 is the pinned table (with the per-request units map); /1 is refused
    "wrong_schema": (table_text(schema="martes.price-table/1"), "price_table_shape_invalid"),
    "extra_key": (table_text(note=CANARY), "price_table_shape_invalid"),
    "no_default": (
        json.dumps({"schema": PRICE_TABLE_SCHEMA, "prices": {}}),
        "price_table_shape_invalid",
    ),
    "prices_not_object": (table_text(prices=[CANARY]), "price_table_shape_invalid"),
    "negative": (
        table_text(default={"input_per_million": -1, "output_per_million": 1}),
        "price_table_entry_invalid",
    ),
    "boolean": (
        table_text(default={"input_per_million": True, "output_per_million": 1}),
        "price_table_entry_invalid",
    ),
    "string": (
        table_text(default={"input_per_million": CANARY, "output_per_million": 1}),
        "price_table_entry_invalid",
    ),
    "missing_field": (table_text(default={"input_per_million": 1}), "price_table_entry_invalid"),
    "extra_field": (
        table_text(default={"input_per_million": 1, "output_per_million": 1, CANARY: 1}),
        "price_table_entry_invalid",
    ),
    "nan": (
        table_text().replace('"input_per_million": 1.0', '"input_per_million": NaN'),
        "price_table_entry_invalid",
    ),
    "too_large": (" " * (MAX_TABLE_BYTES + 1), "price_table_too_large"),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_a_bad_price_table_is_a_configuration_error_with_a_fixed_reason_and_no_content(
    tmp_path: Path, case: str
) -> None:
    content, reason = BAD[case]

    with pytest.raises(ConfigInvalid) as caught:
        load_price_table(write(tmp_path, content))

    assert caught.value.reason_code == reason
    assert caught.value.key == "spend.price_table"
    assert CANARY not in f"{caught.value} {caught.value!r} {vars(caught.value)}"


def test_a_missing_price_table_file_is_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_price_table(tmp_path / "absent.json")

    assert caught.value.reason_code == "price_table_unreadable"
    assert "absent" not in str(caught.value)


def test_the_meter_counts_tokens_at_the_tags_price(tmp_path: Path) -> None:
    meter = SpendMeter(10.0, load_price_table(write(tmp_path, table_text())))

    assert meter.add("tag-a:cloud", 2_000_000, 0) == pytest.approx(1.0)
    assert meter.add("other:cloud", 0, 1_000_000) == pytest.approx(3.0)
    assert meter.used == pytest.approx(3.0)
    assert (meter.cap, meter.reached) == (10.0, False)


def test_the_cap_is_checked_before_a_call_and_reaching_it_refuses_the_next() -> None:
    meter = SpendMeter(1.0, package_price_table())
    meter.check()
    meter.add("t", 400_000, 400_000)
    meter.check()  # 0.8 of 1.0: another call may still start
    meter.add("t", 100_000, 100_000)

    assert meter.reached is True
    with pytest.raises(SpendCapReached):
        meter.check()


def test_a_cap_of_zero_refuses_before_the_first_call() -> None:
    with pytest.raises(SpendCapReached):
        SpendMeter(0.0, package_price_table()).check()


@pytest.mark.parametrize("cap", [-1.0, math.nan, math.inf])
def test_a_cap_is_a_finite_number_not_negative(cap: float) -> None:
    with pytest.raises(ValueError):
        SpendMeter(cap, package_price_table())


def test_token_counts_are_not_negative() -> None:
    with pytest.raises(ValueError):
        SpendMeter(1.0, package_price_table()).add("t", -1, 0)


def test_the_configured_table_prices_a_whole_run(world: Any, tmp_path: Path) -> None:
    prices = write(
        tmp_path,
        table_text(
            default={"input_per_million": 0, "output_per_million": 0},
            prices={
                "deepseek-v4.1-flash:cloud": {
                    "input_per_million": 1000.0,
                    "output_per_million": 2000.0,
                }
            },
        ),
    )
    config = world.configured(extra=f'[spend]\nprice_table = "{prices}"\n')

    result = world.run(config=config).result

    # interpret (400 in, 120 out) and write-up (900 in, 300 out)
    assert result.coverage.spend_used == pytest.approx((1300 * 1000 + 420 * 2000) / 1e6)


def test_a_bad_configured_table_stops_the_run_before_anything_is_sent(
    world: Any, tmp_path: Path
) -> None:
    prices = write(tmp_path, "{")
    config = world.configured(extra=f'[spend]\nprice_table = "{prices}"\n')

    with pytest.raises(ConfigInvalid):
        world.run(config=config)

    assert world.daemon.events == [] and world.opened == 0


def test_the_cap_and_table_of_the_configuration_are_resolved_once(world: Any) -> None:
    settings = TriageSettings.from_config(world.config)

    assert settings.spend_cap == 5.0
    assert settings.prices == package_price_table()
    assert settings.profile == "bare_host" and settings.bind_port == world.config.endpoint.port
