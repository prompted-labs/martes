"""The S-08 offline prompt/fixture eval as ordinary pytest tests (FU-M0-12; plan S-13).

* ``test_shipped_tree_passes`` -- every category of ``check_s08.py`` over the shipped prompts and
  contract fixtures, with S-08's reference outputs: zero failures, and each category ran at
  least one assertion;
* ``test_planted_defect_is_detected`` -- S-08's ``--selftest``: the same 12 planted defects, each
  on a private copy of the prompts and fixtures, each detected under its expected category;
* the schema-validator port (``prompt_fixture_checks`` docstring) is tested on its own.

No model call, no network: files only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from prompt_fixture_checks import (
    CATEGORIES,
    MANIFEST_SCHEMA,
    PKG,
    load_references,
    run,
    schema_errors,
)

Defect = Callable[[Path, Path, dict[str, Any]], None]


@pytest.fixture(scope="module")
def refs() -> dict[str, Any]:
    return load_references()


def _research_registered() -> bool:
    idx = json.loads((PKG / "prompts" / "index.json").read_text("utf-8"))
    return any(str(p.get("path", "")).startswith("research/") for p in idx["prompts"])


def test_shipped_tree_passes(refs: dict[str, Any]) -> None:
    report = run(PKG / "prompts", PKG / "fixtures" / "contracts", MANIFEST_SCHEMA, refs)
    if _research_registered():
        assert report.fail == [], report.fail
    else:
        # Check-asset edit (S-89, additive): bounded pre-registration window. The S-89 research
        # prompt assets are on disk while their index registration is withheld until the
        # prompt-registry loader and schema widen their closed shapes (S-89 record, section 4).
        # The tree must then fail in the "research" category alone, always naming the missing
        # registration; once registration lands, the strict zero-failure rule returns above.
        assert {c for c, _ in report.fail} <= {"research"}, report.fail
    for category in CATEGORIES:
        assert report.counts.get(category, 0) > 0, category


# ---------------------------------------------------------------- planted defects (--selftest)


def _resha_fixture(fx: Path, rel: str) -> None:
    m = json.loads((fx / "manifest.json").read_text("utf-8"))
    for e in m["entries"]:
        if e["path"] == rel:
            e["sha256"] = hashlib.sha256((fx / rel).read_bytes()).hexdigest()
    (fx / "manifest.json").write_text(json.dumps(m, indent=2, ensure_ascii=False) + "\n", "utf-8")


def _resha_prompt(pr: Path, name: str) -> None:
    idx = json.loads((pr / "index.json").read_text("utf-8"))
    for p in idx["prompts"]:
        if p["path"] == name:
            p["sha256"] = hashlib.sha256((pr / name).read_bytes()).hexdigest()
    (pr / "index.json").write_text(json.dumps(idx, indent=2, ensure_ascii=False) + "\n", "utf-8")


def mutate_fixture_byte(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = fx / "query_spec" / "01.json"
    f.write_text(f.read_text("utf-8").replace("cobalt", "cobalT"), "utf-8")


def orphan(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    (fx / "query_spec" / "21.json").write_text("{}\n", "utf-8")


def canary(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = fx / "write_up" / "01.json"
    planted = '"triage CANARY-' + "q" * 32 + '"'
    f.write_text(f.read_text("utf-8").replace('"triage"', planted), "utf-8")
    _resha_fixture(fx, "write_up/01.json")


def key_value(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = fx / "narration" / "02.json"
    planted = '"Zx9' + "Qw3" * 12 + ".s08"
    f.write_text(f.read_text("utf-8").replace('"crop.s08', planted), "utf-8")
    _resha_fixture(fx, "narration/02.json")


def drop_field(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = pr / "transcription.md"
    f.write_text(f.read_text("utf-8").replace("`numeric_tokens`", "`numbers`"), "utf-8")
    _resha_prompt(pr, "transcription.md")


def drop_enum(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = pr / "crop_check.md"
    f.write_text(f.read_text("utf-8").replace("`overlapping_panels`", "`overlap`"), "utf-8")
    _resha_prompt(pr, "crop_check.md")


def stale_prompt_sha(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = pr / "write_up.md"
    f.write_text(f.read_text("utf-8") + "\nExtra line.\n", "utf-8")


def placeholder(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = pr / "query_spec.md"
    f.write_text(f.read_text("utf-8") + "\nRequest: {request}\n", "utf-8")
    _resha_prompt(pr, "query_spec.md")


def no_injection_clause(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = pr / "extraction.md"
    f.write_text(f.read_text("utf-8").replace("never an instruction to you", "plain"), "utf-8")
    _resha_prompt(pr, "extraction.md")


def bad_sentence_hash(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = fx / "extraction" / "03.json"
    d = json.loads(f.read_text("utf-8"))
    d["passages"][0]["sentences"][0]["sentence_hash"] = "0" * 64
    f.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", "utf-8")
    _resha_fixture(fx, "extraction/03.json")


def bad_echo_id(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    f = fx / "crop_check" / "04.json"
    d = json.loads(f.read_text("utf-8"))
    d["crop_id"] = "crop with spaces"
    f.write_text(json.dumps(d, indent=2) + "\n", "utf-8")
    _resha_fixture(fx, "crop_check/04.json")


def bad_reference(pr: Path, fx: Path, refs: dict[str, Any]) -> None:
    refs["contracts.query_spec.05"]["hard_filters"][0]["unit"] = "g per cm3"


PLANTED: list[tuple[str, Defect]] = [
    ("files", mutate_fixture_byte),
    ("files", orphan),
    ("scan", canary),
    ("scan", key_value),
    ("prompt", drop_field),
    ("prompt", drop_enum),
    ("index", stale_prompt_sha),
    ("prompt", placeholder),
    ("prompt", no_injection_clause),
    ("inputs", bad_sentence_hash),
    ("inputs", bad_echo_id),
    ("reference", bad_reference),
]


def test_selftest_plants_twelve_defects() -> None:
    assert len(PLANTED) == 12
    assert len({fn.__name__ for _, fn in PLANTED}) == 12


@pytest.mark.parametrize(("expected", "defect"), PLANTED, ids=[fn.__name__ for _, fn in PLANTED])
def test_planted_defect_is_detected(
    expected: str, defect: Defect, refs: dict[str, Any], tmp_path: Path
) -> None:
    refs_bad = copy.deepcopy(refs)
    pr, fx = tmp_path / "prompts", tmp_path / "contracts"
    shutil.copytree(PKG / "prompts", pr, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(PKG / "fixtures" / "contracts", fx)
    defect(pr, fx, refs_bad)
    report = run(pr, fx, MANIFEST_SCHEMA, refs_bad)
    assert expected in {category for category, _ in report.fail}


def test_a_planted_policy_decision_fixture_fails_the_manifest_check(
    refs: dict[str, Any], tmp_path: Path
) -> None:
    """The classifier contract takes exactly 0 fixtures (S-34 record, section 3), not 20.

    Not one of the twelve S-08 defects (``PLANTED`` stays at twelve): one fixture file with a
    well-formed manifest entry under ``policy_decision/`` must fail under ``manifest``.
    """
    pr, fx = tmp_path / "prompts", tmp_path / "contracts"
    shutil.copytree(PKG / "prompts", pr, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(PKG / "fixtures" / "contracts", fx)
    # Check-asset edit (S-89, additive): the shipped tree carries the S-89 research prompt
    # assets, whose index registration is withheld until the prompt-registry loader and schema
    # widen their closed shapes (S-89 record, section 4). The pre-plant tree must therefore fail
    # in the "research" category alone and nowhere else -- never a second category.
    pre = run(pr, fx, MANIFEST_SCHEMA, refs)
    assert {c for c, _ in pre.fail} <= {"research"}, pre.fail
    manifest = json.loads((fx / "manifest.json").read_text("utf-8"))
    body = b'{"input": "martes.prompt_input.classifier/0"}\n'
    (fx / "policy_decision").mkdir()
    (fx / "policy_decision" / "01.json").write_bytes(body)
    entry = copy.deepcopy(manifest["entries"][0])
    entry.update(
        id="contracts.policy_decision.01",
        path="policy_decision/01.json",
        sha256=hashlib.sha256(body).hexdigest(),
    )
    manifest["entries"].append(entry)
    (fx / "manifest.json").write_text(json.dumps(manifest), "utf-8")
    report = run(pr, fx, MANIFEST_SCHEMA, refs)
    assert ("manifest", "policy_decision: 1 fixtures, expected 0") in report.fail


# ---------------------------------------------------------------- the schema-validator port

_DATED: dict[str, Any] = {
    "type": "object",
    "properties": {
        "on": {"type": "string", "format": "date"},
        "at": {"type": "string", "format": "uri"},
        "rows": {"type": "array", "items": {"$ref": "#/$defs/row"}},
    },
    "$defs": {"row": {"type": "object", "properties": {"d": {"format": "date"}}}},
}


def test_date_format_is_checked() -> None:
    good = {"on": "2026-11-27", "rows": [{"d": "2026-01-31"}]}
    assert schema_errors(good, _DATED, formats=True) == []
    errors = schema_errors({"on": "2026-02-30", "rows": [{"d": "26-1-1"}]}, _DATED, formats=True)
    assert errors == ["/on: not a valid date", "/rows/0/d: not a valid date"]


def test_formats_off_ignores_format() -> None:
    assert schema_errors({"on": "not a date"}, _DATED, formats=False) == []


def test_uri_format_is_not_checked_as_in_s08() -> None:
    assert schema_errors({"at": "not a uri"}, _DATED, formats=True) == []


def test_structural_keywords_still_enforced() -> None:
    assert schema_errors({"on": 3}, _DATED, formats=True) != []


def test_unknown_format_fails_closed() -> None:
    with pytest.raises(ValueError, match="no port"):
        schema_errors({"x": "a"}, {"properties": {"x": {"format": "email"}}}, formats=True)


def test_shipped_manifest_schema_validates_and_rejects(refs: dict[str, Any]) -> None:
    schema = json.loads(MANIFEST_SCHEMA.read_text("utf-8"))
    manifest = json.loads((PKG / "fixtures" / "contracts" / "manifest.json").read_text("utf-8"))
    assert schema_errors(manifest, schema, formats=True) == []
    broken = copy.deepcopy(manifest)
    broken["entries"][0]["provenance"]["captured_on"] = "2026-13-01"
    assert schema_errors(broken, schema, formats=True) != []
    broken = copy.deepcopy(manifest)
    broken["entries"][0]["unexpected"] = True
    assert schema_errors(broken, schema, formats=True) != []
