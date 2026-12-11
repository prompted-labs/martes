"""The wire pass's non-stage criteria: the meter sites, the re-exports and the scan surface.

The meter site is the real ``DaemonClient`` method (not a double): a call made inside a
``martes.stage/1`` stage bills that stage, and a call outside one bills nothing. The re-exports
are the six M3 state components S28 adds to ``martes.state``. The scan is the S14 product scan the
plan makes the instrument for "no ``Agent(`` outside the ingestion helper".
"""

from __future__ import annotations

from martes.llm.client import DaemonClient
from martes.obs.context import stage_context
from martes.orchestrate.spend import SpendMeter, package_price_table


def _client(meter: SpendMeter, seen: list[object]) -> DaemonClient:
    client = object.__new__(DaemonClient)
    client._meter = meter
    client._spend_sink = seen.append
    return client


def test_a_pipeline_stage_bills_the_call_at_its_own_stage() -> None:
    meter = SpendMeter(cap=10.0, table=package_price_table())
    seen: list[object] = []
    client = _client(meter, seen)

    with stage_context("extract"):
        client._record_spend("glm-5.3-flash:cloud", 1_000_000, 0, call_kind="chat")

    assert meter.used == 1.0
    assert len(seen) == 1
    entry = seen[0]
    assert entry.stage == "extract"  # type: ignore[attr-defined]
    assert entry.model_tag == "glm-5.3-flash:cloud"  # type: ignore[attr-defined]


def test_a_call_outside_the_pipeline_bills_nothing() -> None:
    meter = SpendMeter(cap=10.0, table=package_price_table())
    seen: list[object] = []
    client = _client(meter, seen)

    client._record_spend("glm-5.3-flash:cloud", 1_000_000, 0, call_kind="chat")
    with stage_context("interpret"):  # an M1 stage name, not a martes.stage/1 stage
        client._record_spend("glm-5.3-flash:cloud", 1_000_000, 0, call_kind="chat")

    assert meter.used == 0.0
    assert seen == []


def test_an_embedding_call_is_billed_at_zero_and_kept_in_the_split() -> None:
    meter = SpendMeter(cap=10.0, table=package_price_table())
    seen: list[object] = []
    client = _client(meter, seen)

    with stage_context("qdrant"):
        client._record_spend("embeddinggemma-2:440m", 500, 0, call_kind="embed")

    assert meter.used == 0.0
    assert seen and seen[0].usd == 0.0  # type: ignore[attr-defined]
    assert seen[0].stage == "qdrant"  # type: ignore[attr-defined]


def test_the_six_m3_state_components_are_reexported() -> None:
    import martes.state as state

    for name in (
        "ensure_stage_schema",
        "ensure_publication_schema",
        "ensure_crop_schema",
        "ensure_review_schema",
        "ensure_entity_merge_schema",
        "ensure_stage_spend_schema",
        "write_stage",
        "write_publication",
        "write_crops",
        "write_review",
        "write_entity_identity",
        "write_stage_spend",
    ):
        assert hasattr(state, name), name


def test_no_agent_construction_outside_the_ingestion_helper() -> None:
    import importlib.util
    import sys
    from pathlib import Path

    root = Path(__file__).parents[3]
    scans = root / "tests" / "scans" / "code" / "product_scans.py"
    spec = importlib.util.spec_from_file_location("martes_product_scans", scans)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["martes_product_scans"] = module
    spec.loader.exec_module(module)

    findings = module.scan_agent_construction(module.ProductTree(root))
    assert findings == []
