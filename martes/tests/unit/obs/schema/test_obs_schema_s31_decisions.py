"""S-31: the decisions on FU-M0-11, FU-M0-42, FU-M0-08 (PO-R4-05) and FU-M0-15 (b).

Each test pins a decision recorded in the S-31 decisions record, so a later edit that quietly
reverses one fails here instead of slipping through. The receiver config is checked as text
because the venv carries no YAML parser; the one-off YAML parse is recorded in the decisions file.
"""

from __future__ import annotations

import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any, cast

from martes.obs.schema import export_attribute_allowed, export_resource_attributes

REPO_ROOT = Path(__file__).resolve().parents[5]
RECEIVER_CONFIG = REPO_ROOT / "martes" / "deploy" / "otlp-receiver" / "config.yaml"

CARDINALITY_SENTENCE = (
    "A request refused before the content check emits no llm_output_attempt_failed line."
)


def _load(name: str) -> dict[str, Any]:
    text = files("martes.obs.schema").joinpath(name).read_text(encoding="utf-8")
    return cast(dict[str, Any], json.loads(text))


def test_fu_m0_11_sdk_keys_are_not_admitted_to_the_export_allowlist() -> None:
    # Decision: logfire.msg (formatted message text) and logfire.span_type (SDK bookkeeping)
    # stay out of the closed allowlist. No design amendment is needed: the allowlist is already
    # closed by T-8 ("By default, exported spans carry only").
    assert export_attribute_allowed("logfire.msg", "anything") is False
    assert export_attribute_allowed("logfire.span_type", "span") is False
    assert export_attribute_allowed("logfire.msg", "anything", on_event=True) is False


def test_fu_m0_11_resource_attributes_are_only_service_name() -> None:
    assert export_resource_attributes() == {"service.name": "martes"}


def test_fu_m0_11_eu_region_is_not_a_telemetry_target_at_m1() -> None:
    # Decision: the Logfire EU base URL is recorded (logfire-eu.pydantic.dev, read from the
    # installed SDK 5.6.0, not web-verified) and NOT admitted as a destination. A new target is a
    # design change to the package-coded destination rule (T-8), so it is deferred: out of M1
    # unless a design change.
    destination = _load("telemetry_policy.json")["destination"]
    base_urls = {target["base_url"] for target in destination["targets"]}
    assert base_urls == {"https://logfire-us.pydantic.dev", "http://otlp-receiver:4318"}
    assert all("logfire-eu" not in url for url in base_urls)


def test_fu_m0_42_cardinality_wording_is_in_the_addenda() -> None:
    addenda = _load("event_addenda.json")
    (event,) = addenda["events"]
    rule = event["cardinality"]["rule"]
    assert rule.count(CARDINALITY_SENTENCE) == 1


def test_po_r4_05_exc_site_is_deferred_and_not_half_implemented() -> None:
    # Decision: exc_site is deferred (reason in the S-31 decisions record). No schema may carry
    # the field until it is adopted with a closed site vocabulary.
    schema_dir = Path(str(files("martes.obs.schema")))
    for path in schema_dir.iterdir():
        if path.suffix in {".json", ".py"}:
            assert "exc_site" not in path.read_text(encoding="utf-8"), path.name


def test_fu_m0_15_b_receiver_logs_pipeline_is_isolated_in_its_own_file() -> None:
    text = RECEIVER_CONFIG.read_text(encoding="utf-8")
    # Two file exporters, one per signal, and no debug or logging exporter.
    assert re.search(r"^  file/logs:\s*$", text, re.MULTILINE)
    assert re.search(
        r"^    path: /data/\$\{env:MARTES_RUN_ID\}/logs\.jsonl\s*$", text, re.MULTILINE
    )
    assert not re.search(r"^\s*(debug|logging)\s*:\s*$", text, re.MULTILINE)
    # The logs pipeline runs from the otlp receiver into file/logs only.
    assert re.search(
        r"^    logs:\n      receivers: \[otlp\]\n      exporters: \[file/logs\]\s*$",
        text,
        re.MULTILINE,
    )
    # The traces pipeline is unchanged: its own file, not the logs file.
    assert re.search(
        r"^    traces:\n      receivers: \[otlp\]\n      exporters: \[file\]\s*$",
        text,
        re.MULTILINE,
    )


def test_fu_m0_15_b_collector_logs_and_metrics_stay_quiet() -> None:
    text = RECEIVER_CONFIG.read_text(encoding="utf-8")
    # The collector's own output carries no payload bytes (consult C7): logs at warn, metrics off.
    assert re.search(r"^    logs:\n      level: warn\s*$", text, re.MULTILINE)
    assert re.search(r"^    metrics:\n      level: none\s*$", text, re.MULTILINE)
