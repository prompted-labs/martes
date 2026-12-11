"""The run's spend meter and the site price table (design T-8 "Cost signals"; plan S-47).

The spend counter covers every remote-role call, from the token counts the daemon returns. A
price is a number per million tokens, so ``spend_used`` is in the units of the price table: the
site's own estimate, not an invoice (the cloud plan may meter by usage limits).

**The price table.** ``spend.price_table`` names a JSON file (an absolute path, site layer only)::

    {"schema": "martes.price-table/2",
     "default": {"input_per_million": 1.0, "output_per_million": 1.0},
     "prices": {"<model tag>": {"input_per_million": 0.3, "output_per_million": 1.2}},
     "units": {"search.requests": {"unit": "request", "usd_per_unit": 0.005}}}

Version 2 (plan S-96, manifest C7) adds the per-request ``units`` map over the unchanged token
prices. A ``/1`` table is **refused** (``ConfigInvalid``, exit 6), not reinterpreted — the
version bump is the disclosure, and a table this code no longer agrees with must not be
silently re-priced. ``units`` is optional in a site table, and the closed unit-name set is
exactly ``search.requests`` (a future unit gets a ``/3``); a table that does not declare it
prices search requests from the **package default** (below), so a cap is always a stop.
``default`` prices every tag the table does not list; ``prices`` may be empty or absent. A
missing, unreadable, oversize or malformed file is ``ConfigInvalid("spend.price_table")``, exit
6: a cap that cannot be priced must not quietly stop being a cap. With no table set, the
package price is **one unit per million tokens, input and output, and $0.005 per search
request** (a builder-chosen default, so the package cap of 5.0 per run stops a run at about
five million tokens and the cap is always a stop).

**The cap is checked before each remote call**, never during one: a call in flight finishes, and
its tokens count. ``SpendMeter.check`` raises ``SpendCapReached`` (exit 7) when the spend so far
has reached the cap, so a cap of 0 refuses the first remote call.

**The per-stage split.** ``SpendMeter.record`` is the metered call site the pipeline uses: it
bills one call **and** keeps that call's metered split (stage, call kind, tag, tokens, dollars),
so a later ``stage_spend`` row cannot drift from the meter's total by construction. ``stage_totals``
returns the same split aggregated per stage in the fixed stage order, as the
``martes.ingest_result/1`` ``stage_spend`` shape. The dollars an entry carries are the call's own
cost, so the entries' sum is the meter's total with no floating-point re-derivation.

**Local embedding calls cost nothing.** An ``embed`` call kind is a local role and is billed at
exactly ``$0``: ``record`` never consults the price table for it, and the ``stage_spend`` table
refuses an embedding row whose ``usd`` is non-zero. That is the DoD's "any non-zero embedding row
fails", made structural rather than a caller's habit.

**Search requests are a second billed unit** with the same discipline. ``check_request``
refuses the next search dispatch **before it is sent**, and ``add_request`` bills one dispatched
request at exactly the ``search.requests`` list price — one unit, whether the request succeeds,
fails or is rate-limited (D15 §4 counts conservatively). **Spend is computed at list price
only; the provider's free credit is never netted** — no credit balance offsets what a run
counts, so the metered spend is the site's own upper bound, not an invoice.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal

from martes.config import ConfigInvalid
from martes.contracts.ingest_result import StageSpend
from martes.contracts.stage import STAGE_ORDER, StageName
from martes.orchestrate.errors import SpendCapReached

# The metered call's own kind: the ledger's closed vocabulary (``llm/roles.py:69``), which the
# ``stage_spend`` table pins too. A local role is ``embed`` and bills nothing; every remote role
# is ``chat`` (and a decision call would be ``decision``).
CallKind = Literal["chat", "embed", "decision"]

__all__ = [
    "CallKind",
    "DEFAULT_PRICE",
    "MAX_TABLE_BYTES",
    "PACKAGE_UNITS",
    "PRICE_TABLE_KEY",
    "PRICE_TABLE_SCHEMA",
    "SEARCH_REQUESTS_UNIT",
    "SEARCH_REQUEST_PRICE",
    "Price",
    "PriceTable",
    "SpendEntry",
    "SpendMeter",
    "UnitPrice",
    "load_price_table",
    "package_price_table",
]

PRICE_TABLE_KEY: Final = "spend.price_table"
PRICE_TABLE_SCHEMA: Final = "martes.price-table/2"
MAX_TABLE_BYTES: Final = 64 * 1024
MAX_TAGS: Final = 64
_PRICE_KEYS: Final = frozenset({"input_per_million", "output_per_million"})
_TOKENS: Final = 1_000_000.0

# The per-request units a /2 table may declare (manifest C7): one unit, today. A future unit
# gets martes.price-table/3.
SEARCH_REQUESTS_UNIT: Final = "search.requests"
_UNIT_NAMES: Final = frozenset({SEARCH_REQUESTS_UNIT})
_UNIT_KEYS: Final = frozenset({"unit", "usd_per_unit"})
REQUEST_UNIT: Final = "request"
_UNITS_PER_TABLE: Final = 8
# The package's own search-request price (D15 §4): one dispatched request is exactly $0.005.
SEARCH_REQUEST_PRICE: Final = 0.005


@dataclass(frozen=True)
class Price:
    """What one million tokens cost, in the table's own units."""

    input_per_million: float
    output_per_million: float


DEFAULT_PRICE: Final = Price(1.0, 1.0)


@dataclass(frozen=True)
class UnitPrice:
    """What one billed unit costs and what the unit is counted in (a closed literal)."""

    unit: str
    usd_per_unit: float


# The table a table without ``units`` inherits: the package default carries the search unit,
# so a cap is always a stop even when the site's table prices tokens only.
PACKAGE_UNITS: Final = MappingProxyType(
    {SEARCH_REQUESTS_UNIT: UnitPrice("request", SEARCH_REQUEST_PRICE)}
)


@dataclass(frozen=True)
class PriceTable:
    """The price of each model tag, with a default for a tag the table does not list, and
    the per-request units (inherited from the package default where the table says none)."""

    default: Price = DEFAULT_PRICE
    by_tag: Mapping[str, Price] = field(default_factory=lambda: MappingProxyType({}))
    units: Mapping[str, UnitPrice] = field(default_factory=lambda: PACKAGE_UNITS)

    def price_for(self, tag: str) -> Price:
        return self.by_tag.get(tag, self.default)

    def cost(self, tag: str, input_tokens: int, output_tokens: int) -> float:
        price = self.price_for(tag)
        return (
            input_tokens * price.input_per_million + output_tokens * price.output_per_million
        ) / _TOKENS

    def request_price(self) -> float:
        """The list price of one search request (the ``search.requests`` unit)."""
        return self.units[SEARCH_REQUESTS_UNIT].usd_per_unit


def package_price_table() -> PriceTable:
    """The table used when ``spend.price_table`` is unset: one unit per million tokens, and
    $0.005 per search request."""
    return PriceTable()


def _invalid(reason_code: str, layer: str) -> ConfigInvalid:
    return ConfigInvalid(PRICE_TABLE_KEY, layer=layer, reason_code=reason_code)


def _price(value: object, layer: str) -> Price:
    if not isinstance(value, dict) or set(value) != _PRICE_KEYS:
        raise _invalid("price_table_entry_invalid", layer)
    numbers: dict[str, float] = {}
    for key, raw in value.items():
        if (
            isinstance(raw, bool)
            or not isinstance(raw, int | float)
            or not math.isfinite(raw)
            or raw < 0
        ):
            raise _invalid("price_table_entry_invalid", layer)
        numbers[key] = float(raw)
    return Price(numbers["input_per_million"], numbers["output_per_million"])


def _unit_entry(value: object, layer: str) -> UnitPrice:
    """One ``units`` entry: the closed ``{"unit", "usd_per_unit"}`` pair, a closed unit
    literal and a non-negative finite list price."""
    if not isinstance(value, dict) or set(value) != _UNIT_KEYS:
        raise _invalid("price_table_entry_invalid", layer)
    if value["unit"] != REQUEST_UNIT:  # the closed literal; never echoed on failure (MF-4)
        raise _invalid("price_table_entry_invalid", layer)
    raw_price = value["usd_per_unit"]
    if (
        isinstance(raw_price, bool)
        or not isinstance(raw_price, int | float)
        or not math.isfinite(raw_price)
        or raw_price < 0
    ):
        raise _invalid("price_table_entry_invalid", layer)
    return UnitPrice(REQUEST_UNIT, float(raw_price))


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate object key")
    return dict(pairs)


def load_price_table(path: Path | None, *, layer: str = "site") -> PriceTable:
    """The table in ``path``, or the package table when ``path`` is ``None``."""
    if path is None:
        return package_price_table()
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_TABLE_BYTES + 1)
    except OSError:
        raise _invalid("price_table_unreadable", layer) from None
    if len(raw) > MAX_TABLE_BYTES:
        raise _invalid("price_table_too_large", layer)
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError):
        raise _invalid("price_table_not_json", layer) from None
    if (
        not isinstance(document, dict)
        or document.get("schema") != PRICE_TABLE_SCHEMA
        or not set(document) <= {"schema", "default", "prices", "units"}
        or "default" not in document
    ):
        raise _invalid("price_table_shape_invalid", layer)
    default = _price(document["default"], layer)
    listed = document.get("prices", {})
    if not isinstance(listed, dict) or len(listed) > MAX_TAGS:
        raise _invalid("price_table_shape_invalid", layer)
    by_tag = {str(tag): _price(value, layer) for tag, value in listed.items()}
    declared_units = document.get("units", {})
    if not isinstance(declared_units, dict) or len(declared_units) > _UNITS_PER_TABLE:
        raise _invalid("price_table_shape_invalid", layer)
    units = dict(PACKAGE_UNITS)
    for name, value in declared_units.items():
        if name not in _UNIT_NAMES:
            raise _invalid("price_table_entry_invalid", layer)
        units[str(name)] = _unit_entry(value, layer)
    return PriceTable(
        default=default, by_tag=MappingProxyType(by_tag), units=MappingProxyType(units)
    )


@dataclass(frozen=True)
class SpendEntry:
    """One metered call's split: the stage, kind and tag that billed it, its tokens and dollars.

    The metered subset of a ``stage_spend`` row: the run and publication identity and the
    timestamp are the caller's to add at the write site, so this record carries only what the
    meter itself decides. ``usd`` is the call's own cost (``0.0`` for a local ``embed`` call), so
    the entries' sum equals the meter's total.
    """

    stage: StageName
    call_kind: CallKind
    model_tag: str
    input_tokens: int
    output_tokens: int
    usd: float


class SpendMeter:
    """The run's spend so far, against its cap, and the per-stage split it bills."""

    def __init__(self, cap: float, table: PriceTable) -> None:
        if not math.isfinite(cap) or cap < 0:
            raise ValueError("a spend cap is a finite number, not negative")
        self._cap = float(cap)
        self._table = table
        self._used = 0.0
        self._entries: list[SpendEntry] = []

    @property
    def used(self) -> float:
        return self._used

    @property
    def cap(self) -> float:
        return self._cap

    @property
    def reached(self) -> bool:
        return self._used >= self._cap

    @property
    def entries(self) -> tuple[SpendEntry, ...]:
        """Every metered call's split, in billing order."""
        return tuple(self._entries)

    def _cost(self, tag: str, input_tokens: int, output_tokens: int, *, billable: bool) -> float:
        """One call's list-price cost; a local (non-billable) call is exactly ``0.0``."""
        if input_tokens < 0 or output_tokens < 0:
            raise ValueError("token counts are not negative")
        if not billable:
            return 0.0
        return self._table.cost(tag, input_tokens, output_tokens)

    def add(
        self,
        tag: str,
        input_tokens: int,
        output_tokens: int,
        *,
        billable: bool = True,
    ) -> float:
        """Count one remote call's tokens; return the run's spend so far.

        ``billable=False`` counts a local call's tokens (a caller that keeps the counts) without
        pricing them: a local role costs nothing. The token counts are still validated, so a
        negative count is refused wherever it arrives.
        """
        self._used += self._cost(tag, input_tokens, output_tokens, billable=billable)
        return self._used

    def record(
        self,
        tag: str,
        input_tokens: int,
        output_tokens: int,
        *,
        stage: StageName,
        call_kind: CallKind,
        model_tag: str | None = None,
    ) -> SpendEntry:
        """Bill one call **and** keep its per-stage split; return that split.

        This is the metered call site: one call, two records — the running total and the entry a
        ``stage_spend`` row is written from. An ``embed`` call is a local role and is billed at
        exactly ``$0``; every other kind is priced by the table. ``model_tag`` defaults to
        ``tag`` (the price-table key), so a caller that already has the tag need not repeat it.
        """
        cost = self._cost(tag, input_tokens, output_tokens, billable=call_kind != "embed")
        self._used += cost
        entry = SpendEntry(
            stage=stage,
            call_kind=call_kind,
            model_tag=model_tag if model_tag is not None else tag,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            usd=cost,
        )
        self._entries.append(entry)
        return entry

    def stage_totals(self) -> tuple[StageSpend, ...]:
        """The metered split aggregated per stage, in the fixed stage order.

        Each stage totals its entries' calls, tokens and dollars. The per-call entries sum to the
        meter's ``used`` bit-for-bit (same additions, same order); a per-stage grouping reorders
        those additions, so the stage totals agree with ``used`` to float tolerance and a caller
        comparing aggregates compares with one. A stage with no metered call is absent rather
        than reported as a zero row.
        """
        totals: dict[str, list[float | int]] = {}
        for entry in self._entries:
            calls, input_tokens, output_tokens, usd = totals.get(entry.stage, [0, 0, 0, 0.0])
            totals[entry.stage] = [
                calls + 1,
                input_tokens + entry.input_tokens,
                output_tokens + entry.output_tokens,
                usd + entry.usd,
            ]
        return tuple(
            StageSpend(
                stage=stage,
                calls=int(totals[stage][0]),
                input_tokens=int(totals[stage][1]),
                output_tokens=int(totals[stage][2]),
                usd=float(totals[stage][3]),
            )
            for stage in STAGE_ORDER
            if stage in totals
        )

    def check(self, *, stage: StageName | None = None) -> None:
        """Refuse the next remote call if the cap has been reached (``SpendCapReached``).

        ``stage``, when the caller knows it, rides the refusal as an attribute so a failing
        stage can be reported; the message stays fixed.
        """
        if self.reached:
            raise SpendCapReached(stage=stage)

    def check_request(self) -> None:
        """Refuse the next **search dispatch** if the cap has been reached (``SpendCapReached``).

        The caller checks before dispatching: a request the meter refused is never sent.
        """
        if self.reached:
            raise SpendCapReached

    def add_request(self) -> float:
        """Bill one **dispatched** search request at list price; return the spend so far.

        One dispatched request costs exactly one ``search.requests`` unit (the package table:
        $0.005) — a request bills whether it succeeds, fails or is rate-limited, because a
        dispatched call has been paid for (D15 §4 counts conservatively). Spend is computed at
        list price only: **the provider's free credit is never netted.**
        """
        self._used += self._table.request_price()
        return self._used
