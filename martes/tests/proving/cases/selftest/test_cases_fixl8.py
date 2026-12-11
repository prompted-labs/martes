"""fixL8 (S-13): PT-8 uses only records that ran on the given pins file (S-25 PT-8 verdict), and
sessiontags pins every start-up field to the FIRST read (FU-M0-28 R12-2)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_cases_pt8 import ENGINE, OLD, PINS, TEST_RUNNER, by_name, full_records, write

from proving.cases import sessiontags
from proving.cases.catalog import case
from proving.cases.pt8 import (
    NOT_RUN_NO_PINS,
    NOT_RUN_NO_RECORDS,
    RECORDS_ENV,
    build_figures,
    judge_pt8,
    record_skip,
    result_skip,
    run_pt8,
)
from proving.cases.replynames import SCHEMA


def _on(item: dict[str, Any], image_id: str, kind: str = "test_runner") -> dict[str, Any]:
    """``item`` as if it ran on ``image_id`` (the record's image and every result's)."""
    item["images"] = {
        kind: {
            "reference": f"martes-{kind}",
            "observed": image_id,
            "pinned": image_id,
            "matches_pin": True,
        }
    }
    for result in item["results"]:
        result["image"], result["image_id"] = kind, image_id
    return item


def _superseded() -> list[dict[str, Any]]:
    """Pin-5/6-shaped records: credited on their own run's pin, not on the given one."""
    old = [_on(r, OLD) for r in full_records()]
    for item in old:
        item["run_id"] = "old" + item["run_id"]
    return old


# ----------------------------------------------------------------- PT-8: records on the pins


def test_records_on_a_superseded_pin_are_skipped_with_a_code() -> None:
    """The S-25 defect: pin-5 and pin-6 results counted as credited."""
    out = judge_pt8(full_records() + _superseded(), pins=PINS)
    assert out.status == "recorded"
    assert out.measures["source_runs"] == ["run18", "run19", "run22"]
    figures = out.measures["figures"]
    for figure in figures:
        assert not any(str(r).startswith("old") for r in figure["run_ids"]), figure
    skipped = out.measures["skipped_results"]
    assert {s["run_id"] for s in skipped} == {"oldrun18", "oldrun19", "oldrun22"}
    assert {s["code"] for s in skipped} == {"record_image_not_on_given_pins"}
    assert out.measures["skipped_by_code"] == {"record_image_not_on_given_pins": 5}
    assert out.measures["pins_image_ids"] == {"engine": ENGINE, "test_runner": TEST_RUNNER}
    assert "given pins" in out.measures["credited_only"]


def test_only_superseded_records_are_not_run() -> None:
    out = judge_pt8(_superseded(), pins=PINS)
    assert out.status == "not_run" and out.reason == NOT_RUN_NO_RECORDS


def test_the_given_pins_decide_which_records_count() -> None:
    """The same records, judged on the old pins file, count the other way round."""
    old_pins = {"engine": ENGINE, "test_runner": OLD}
    out = judge_pt8(full_records() + _superseded(), pins=old_pins)
    assert out.measures["source_runs"] == ["oldrun18", "oldrun19", "oldrun22"]
    assert {s["run_id"] for s in out.measures["skipped_results"]} == {"run18", "run19", "run22"}


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda r: r.update(images={}), "record_images_unrecorded"),
        (lambda r: r.pop("images"), "record_images_unrecorded"),
        (
            lambda r: r.update(images={"otlp_receiver": {"observed": TEST_RUNNER}}),
            "record_image_kind_not_pinned",
        ),
        (
            lambda r: r["images"]["test_runner"].update(observed=OLD),
            "record_image_not_on_given_pins",
        ),
        (
            lambda r: r["images"].update(engine={"observed": OLD}),
            "record_image_not_on_given_pins",
        ),  # one image off the pins: the whole record
        (lambda r: r["images"].update(engine="sha256:x"), "record_image_not_on_given_pins"),
    ],
)
def test_a_record_off_the_pins_is_refused_by_code(change: Any, code: str) -> None:
    item = full_records()[0]
    assert record_skip(item, PINS) is None
    change(item)
    assert record_skip(item, PINS) == code
    out = judge_pt8([item, *full_records()[1:]], pins=PINS)
    assert "run18" not in out.measures["source_runs"]
    assert {s["code"] for s in out.measures["skipped_results"]} == {code}


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda r: r.update(credited=False), "not_credited"),
        (lambda r: r.update(image_id=OLD), "image_not_on_given_pins"),
        (lambda r: r.update(image_id=None), "image_id_unrecorded"),
        (lambda r: r.update(image_id="sha256:short"), "image_id_unrecorded"),
        (lambda r: r.update(image="otlp_receiver"), "image_kind_not_pinned"),
        (lambda r: r.update(image="engine"), "image_not_on_given_pins"),  # another kind's pin
    ],
)
def test_a_result_off_the_pins_is_skipped_by_code(change: Any, code: str) -> None:
    records = full_records()
    target = records[0]["results"][0]  # run18 pt-1.c (the deepseek window)
    assert result_skip(target, PINS) is None
    change(target)
    assert result_skip(target, PINS) == code
    out = judge_pt8(records, pins=PINS)
    assert out.measures["skipped_results"] == [{"run_id": "run18", "name": "pt-1.c", "code": code}]
    throughput = by_name(out.measures["figures"])["cloud_throughput"]
    assert [r["run_id"] for r in throughput["value"]] == ["run19"]


def test_observations_of_a_record_off_the_pins_are_not_used() -> None:
    records = full_records()
    old = _superseded()
    old[2]["observations"] = {
        "documented_claimify_calls_per_paper": {"source": "design section 4", "value": 14},
        "account_usage": {"requests_today": 120},
    }
    figures = by_name(build_figures(records + old, pins=PINS))
    assert figures["claimify_calls_per_paper"]["status"] == "unknown"
    assert figures["account_usage_figures"]["status"] == "unknown"
    assert (
        by_name(build_figures(old, pins={"test_runner": OLD}))["account_usage_figures"]["status"]
        == "observed"
    )


@pytest.mark.parametrize(
    "pins", [None, {}, {"test_runner": "sha256:short"}, {"test_runner": 7}, ["sha256:" + "1" * 64]]
)
def test_without_usable_pins_nothing_is_matched_and_the_case_is_not_run(pins: Any) -> None:
    out = judge_pt8(full_records(), pins=pins)
    assert out.status == "not_run" and out.reason == NOT_RUN_NO_PINS


def test_run_pt8_matches_records_on_disk_to_the_given_pins(tmp_path: Path) -> None:
    for item in full_records() + _superseded():
        write(tmp_path / item["step_id"] / item["run_id"] / "run_record.json", item)
    out = run_pt8({RECORDS_ENV: str(tmp_path)}, pins=PINS)
    assert out.status == "recorded" and out.measures["source_runs"] == ["run18", "run19", "run22"]
    assert run_pt8({RECORDS_ENV: str(tmp_path)}, pins=None).reason == NOT_RUN_NO_PINS


def test_the_live_pt8_test_passes_the_session_pins() -> None:
    source = (Path(__file__).resolve().parents[4] / case("PT-8").test_file).read_text("utf-8")
    assert "run_pt8(default_root=STAGING_ROOT, pins=h.pins.pins)" in source


# ----------------------------------------------------------------- sessiontags: the first read


def _artifact(tmp_path: Path, per_role: dict[str, Any]) -> None:
    directory = tmp_path / "reply_names"
    directory.mkdir(exist_ok=True)
    artifact = {"schema": SCHEMA, "per_role": {"ingestion": per_role}}
    (directory / "a.json").write_text(json.dumps(artifact), encoding="utf-8")


def _entry(**fields: Any) -> Any:
    values = {"remote_model": "m", "remote_host": "h", "digest": "d", **fields}
    return SimpleNamespace(
        name="glm-5.3-flash:cloud",
        names=lambda: ("glm-5.3-flash:cloud",),
        remote_model=values["remote_model"],
        remote_fields={
            "remote_model": values["remote_model"],
            "remote_host": values["remote_host"],
        },
        digest=values["digest"],
    )


def _codes(tmp_path: Path, entries: list[Any]) -> list[str]:
    record = sessiontags.session_end(tmp_path, body=b"x", parse=lambda _b: entries)
    codes: list[str] = record["artifacts"][0]["roles"]["ingestion"]["codes"]
    return codes


@pytest.mark.parametrize(
    ("field", "code"),
    [
        ("remote_model", "remote_model_changed"),
        ("remote_host", "remote_host_changed"),
        ("digest", "digest_changed"),
    ],
)
def test_every_startup_field_is_the_first_read(tmp_path: Path, field: str, code: str) -> None:
    """R12-2: two reads differing in ``field`` only; the start-up value is the first."""
    reads = {
        f: [{"name": v}, {"name": v}]
        for f, v in (("remote_model", "m"), ("remote_host", "h"), ("digest", "d"))
    }
    reads[field] = [{"name": "first"}, {"name": "later"}]
    _artifact(
        tmp_path,
        {"tag": {"name": "glm-5.3-flash:cloud"}, "reads": 2, "listed": [True, True], **reads},
    )
    assert _codes(tmp_path, [_entry(**{field: "first"})]) == []
    assert _codes(tmp_path, [_entry(**{field: "later"})]) == [code]


def test_listed_at_startup_is_the_first_read(tmp_path: Path) -> None:
    """R12-2 for ``listed``: listed at the first read, not at a later one."""
    same = [{"name": "m"}, {"name": "m"}]
    base = {
        "tag": {"name": "glm-5.3-flash:cloud"},
        "reads": 2,
        "remote_model": same,
        "remote_host": [{"name": "h"}] * 2,
        "digest": [{"name": "d"}] * 2,
    }
    _artifact(tmp_path, {**base, "listed": [True, False]})
    assert _codes(tmp_path, [_entry()]) == []
    (tmp_path / "reply_names" / "a.json").unlink()
    _artifact(tmp_path, {**base, "listed": [False, True]})
    assert "listing_changed" in _codes(tmp_path, [_entry()])


# ----------------------------------------------------------------- FU-M0-31: the PT-4 text


def test_the_pt4_criterion_names_the_gating_normalisation_version() -> None:
    criterion = case("PT-4").criterion
    assert "`pt4.normalisation` version 1.1.0 (the gate;" in criterion
    assert "version 1.0.0 is also scored, reported only" in criterion
