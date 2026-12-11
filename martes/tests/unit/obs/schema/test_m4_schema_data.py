"""B0B-data: M4's observability registry, checked as data.

The registry under test is ``obs/schema/m4_events.json`` (the twenty-three names the
design fixes), ``obs/schema/m4_alerts.json`` (the two alert rows), the M4 block in
``obs/schema/retention.json`` and the M4 pin in ``obs/schema/export_allowlist.json``. Data
only, exactly like ``m1_events.json`` / ``m2_events.json`` / ``m3_events.json``: the
emitting code is a later step's, and this file checks the registry itself.

Each test below is a falsifier, not a restatement:

* the twenty-three names are checked **in both directions** against the design's list, and
  against the names of every earlier milestone's registry -- a twenty-fourth name, a
  duplicate, or a name borrowed from M1, M2 or M3 fails;
* the closed label vocabularies are exercised through the **repo's own** closed-counter
  mechanism (``obs.counters.ClosedCounter`` / ``FieldRule``), so a value outside a set is
  refused by the code that will read the registry, not by a re-implementation of the rule
  inside the test;
* the quarantine vocabulary is checked to be **referenced** from M3's registry and never
  copied: the reference resolves to M3's own object, and M3's pattern appears nowhere in
  M4's file, so a copy of M3's set fails;
* each alert row must name a counter the registry declares, and a row naming an
  undeclared counter is reported by the same check that passes the real rows;
* ``retraction`` and ``review_decision`` must survive every tier that could remove them.

The design's own list is transcribed here (the twenty-three names, the thirteen forbidden
field names). Everything else is computed from the files on disk, so the test cannot drift
away from the registries it checks.
"""

from __future__ import annotations

import json
import re
from importlib.resources import files
from typing import Any, cast

import pytest

from martes.obs.counters import ClosedCounter, FieldRule

# --- the design's lists (transcribed from the design record) ----------------------------

#: des:381, 4.17.1 -- the twenty-three names, in the design's order.
DESIGN_NAMES: tuple[str, ...] = (
    "triage_coverage",
    "triage_nominate",
    "triage_wait",
    "triage_store_query",
    "triage_fuse",
    "ask_interpret",
    "ask_fetch",
    "ask_coverage",
    "ask_nominate",
    "ask_wait",
    "ask_store_query",
    "ask_answer",
    "ask_validate",
    "ask_render",
    "retract_step",
    "review_resolve",
    "doi_terminal",
    "coverage_gap",
    "provenance_unresolved",
    "claim_unresolved",
    "paper_evidence_dropped",
    "wait_long",
    "retraction_completed_at_startup",
)

#: des:385, 4.17.3 -- the names M4 adds to M3's forbidden list.
DESIGN_FORBIDDEN: frozenset[str] = frozenset(
    {
        "question",
        "answer",
        "statement",
        "claim_text",
        "sentence",
        "quote",
        "doi",
        "citation",
        "formula",
        "value",
        "candidate",
        "target",
        "property_text",
        "binding",
    }
)

#: des:383, 4.17.2 -- the closed counter-label names.
DESIGN_LABEL_NAMES: frozenset[str] = frozenset(
    {"mode", "stage", "state", "reason_code", "source", "store"}
)

#: The export-allowlist attribute ids as they stood before the M4 edit (the M4
#: edit is data only and changes no attribute).
EXPORT_ATTRIBUTE_IDS_BEFORE_M4: frozenset[str] = frozenset(
    {
        "allow_run_id",
        "allow_job_id",
        "allow_origin_run_id",
        "allow_stage",
        "allow_event",
        "allow_reason_code",
        "allow_error_type_on_exception_events",
        "allow_counts",
        "allow_token_counts",
        "allow_durations",
        "allow_model_tag",
        "allow_endpoint_id",
        "allow_path",
        "allow_output_mode",
        "allow_evidence_snapshot_id",
        "allow_rank_list_hash",
        "allow_effective_config_hash",
        "allow_prompt_sha256",
        "allow_content_sha256_paper_derived_only",
        "allow_status_code",
    }
)

#: The tables the design says are never pruned (des:399).
NEVER_PRUNED_TABLES: frozenset[str] = frozenset({"retraction", "review_decision"})


# --- the files ------------------------------------------------------------------------------


def _read(name: str) -> dict[str, Any]:
    """One schema file, as data."""
    path = files("martes.obs.schema") / name
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _registry() -> dict[str, Any]:
    return _read("m4_events.json")


def _alerts() -> dict[str, Any]:
    return _read("m4_alerts.json")


def _rows() -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], _registry()["events"])


def _counter_rows() -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], _registry()["counters"])


def _names_in(registry: dict[str, Any]) -> set[str]:
    """Every name a registry declares: its rows, its log events and its counter names."""
    names: set[str] = set()
    for key in ("events", "counters"):
        for row in cast(list[dict[str, Any]], registry.get(key, [])):
            names.add(str(row["name"]))
            if "log_event" in row and row["log_event"] is not None:
                names.add(str(row["log_event"]))
            counter = row.get("counter")
            if isinstance(counter, dict):
                names.add(str(counter["name"]))
    return names


# --- criterion 1: the twenty-three names ------------------------------------------------------


def test_the_registry_declares_exactly_the_designs_twenty_three_names() -> None:
    """The design's list, in both directions: no name added, none dropped, none renamed."""
    rows = _rows()
    names = [str(row["name"]) for row in rows]
    assert len(rows) == 23
    assert len(set(names)) == len(names), "a duplicate name"
    assert set(names) == set(DESIGN_NAMES)
    # The registry groups its rows: the seventeen lines first, then the six counters.
    assert [index for index, row in enumerate(rows) if row["log_event"] is not None] == list(
        range(17)
    )


def test_no_m4_name_collides_with_an_earlier_milestones_registry() -> None:
    """M1, M2 and M3 keep their names; M4 adds none of theirs."""
    mine = {str(row["name"]) for row in _rows()}
    for earlier in ("m1_events.json", "m2_events.json", "m3_events.json"):
        theirs = _names_in(_read(earlier))
        assert not mine & theirs, f"{earlier} shares a name with M4: {sorted(mine & theirs)}"


def test_the_registry_splits_into_seventeen_lines_and_six_counters() -> None:
    """Seventeen rows are log events, six are counters, and the two never overlap."""
    lines = [row for row in _rows() if row["log_event"] is not None]
    counters = [row for row in _rows() if row["counter"] is not None]
    assert len(lines) == 17
    assert len(counters) == 6
    for row in lines:
        assert row["counter"] is None, f"{row['name']} carries both a log event and a counter"
        assert row["log_event"] == row["name"]
    for row in counters:
        assert row["log_event"] is None, f"{row['name']} carries a log event and a counter"


def test_the_counters_array_agrees_with_the_event_rows() -> None:
    """The two arrays repeat the same six rows; the repetition may not drift."""
    from_events = {str(row["name"]): row for row in _rows() if row["counter"] is not None}
    from_counters = {str(row["name"]): row for row in _counter_rows()}
    assert set(from_events) == set(from_counters)
    for name, row in from_counters.items():
        assert row["counter"] == from_events[name]["counter"], name
        assert row["kind"] == from_events[name]["kind"], name
        assert row["failure"] == from_events[name]["failure"], name


def test_every_row_is_classified_and_the_failure_text_sits_on_the_failure_rows() -> None:
    """kind is required and the failure text belongs to the failure rows alone."""
    for row in _rows():
        assert row["kind"] in {"failure", "observability"}, row["name"]
        if row["kind"] == "failure":
            assert isinstance(row["failure"], str) and row["failure"], row["name"]
        else:
            assert row["failure"] is None, row["name"]


# --- criterion 2: the closed label vocabularies ---------------------------------------------


def test_every_counter_label_name_is_in_the_designs_closed_set() -> None:
    """des:383: mode, stage, state, reason_code, source, store -- and never doi or job_id."""
    allowed = set(cast(list[str], _registry()["label_names"]["allowed"]))
    assert DESIGN_LABEL_NAMES <= allowed
    for row in _counter_rows():
        labels = cast(list[str], row["counter"]["labels"])
        for label in labels:
            assert label in allowed, f"{row['name']}: label {label!r} is outside the closed set"
        assert set(labels) == set(cast(dict[str, str], row["label_vocabularies"]))


def test_every_closed_label_vocabulary_carries_the_reserved_other() -> None:
    """A value outside the set is recorded as `other`, so `other` is in the set."""
    registry = _registry()
    vocabularies = cast(dict[str, Any], registry["vocabularies"])
    for row in _counter_rows():
        for vocabulary_name in cast(dict[str, str], row["label_vocabularies"]).values():
            vocabulary = cast(dict[str, Any], vocabularies[vocabulary_name])
            if "values" not in vocabulary:
                continue  # a referenced vocabulary: M3's own, resolved elsewhere
            assert "other" in cast(list[str], vocabulary["values"]), vocabulary_name
            assert all(isinstance(value, str) for value in vocabulary["values"]), vocabulary_name


def _closed_rule(name: str, values: list[str]) -> FieldRule:
    return FieldRule(
        name=name,
        kind="enum",
        values=frozenset(values),
        always=True,
        minimum=None,
        pattern=None,
        max_length=None,
    )


def _rule_for(counter_name: str, label: str) -> FieldRule:
    """The closed rule for one counter label, resolved from the registry's own vocabularies."""
    registry = _registry()
    vocabularies = cast(dict[str, Any], registry["vocabularies"])
    row = next(r for r in _counter_rows() if r["counter"]["name"] == counter_name)
    vocabulary_name = str(cast(dict[str, str], row["label_vocabularies"])[label])
    vocabulary = cast(dict[str, Any], vocabularies[vocabulary_name])
    if "values" in vocabulary:
        return _closed_rule(label, cast(list[str], vocabulary["values"]))
    # A referenced vocabulary: resolve it in the registry it points at.
    reference = cast(dict[str, Any], registry["references"])[str(vocabulary["reference"])]
    source = _read(str(reference["file"]).rsplit("/", 1)[-1])
    resolved = cast(dict[str, Any], source["vocabularies"])[str(reference["vocabulary"])]
    return FieldRule(
        name=label,
        kind="pattern",
        values=None,
        always=True,
        minimum=None,
        pattern=re.compile(str(resolved["pattern"])),
        max_length=int(resolved["maxLength"]),
    )


@pytest.mark.parametrize(
    ("counter_name", "label", "inside", "outside"),
    [
        ("doi_terminal_count", "state", "published", "not_a_closed_state"),
        ("doi_terminal_count", "reason_code", "retracted", "not_a_closed_reason"),
        ("coverage_gap_count", "source", "optimade", "not_a_closed_source"),
        ("coverage_gap_count", "reason_code", "no_value", "not_a_closed_reason"),
        ("wait_long_count", "reason_code", "wait_timeout", "not_a_closed_reason"),
        ("paper_evidence_dropped_count", "reason_code", "provenance_unresolved", "Not A Code"),
    ],
)
def test_a_value_outside_a_closed_label_set_is_refused(
    counter_name: str, label: str, inside: str, outside: str
) -> None:
    """The repo's own closed-counter mechanism refuses the value; the in-set value passes."""
    row = next(r for r in _counter_rows() if r["counter"]["name"] == counter_name)
    rules = {
        name: _rule_for(counter_name, name)
        for name in cast(list[str], row["counter"]["labels"])
    }
    closed = ClosedCounter(counter_name, rules)
    # Every label of the counter takes an in-set value; the one under test then takes one
    # that is outside its set, and the mechanism refuses it.
    labels: dict[str, str] = {}
    for name, rule in rules.items():
        if name == label or not rule.values:
            labels[name] = inside
        else:
            labels[name] = sorted(str(value) for value in rule.values)[0]
    closed.add(1, **labels)  # the in-set value is accepted
    with pytest.raises(ValueError):
        closed.add(1, **{**labels, label: outside})


def test_the_quarantine_vocabulary_is_referenced_from_m3_and_never_copied() -> None:
    """M4 resolves M3's vocabulary in M3's registry; it holds no copy of it."""
    registry = _registry()
    reference = cast(dict[str, Any], registry["references"])["quarantine_reason"]
    m3 = _read("m3_events.json")
    assert reference["registry"] == m3["policy"]
    assert str(reference["file"]).endswith("m3_events.json")
    resolved = cast(dict[str, Any], m3["vocabularies"])[str(reference["vocabulary"])]
    # The reference resolves to M3's own object, not to a copy of it.
    assert resolved is m3["vocabularies"]["counter_reason_label"]
    assert "pattern" in resolved and "maxLength" in resolved
    # M4's file carries neither the pattern nor an enumeration of M3's vocabulary.
    assert "pattern" not in reference
    assert "values" not in reference
    assert "members" not in reference
    assert str(resolved["pattern"]) not in json.dumps(registry)
    assert "counter_reason_label" not in registry["vocabularies"]


def test_the_vocabularies_that_use_the_reference_say_so() -> None:
    """The two vocabularies that draw on M3 name the reference and enumerate nothing."""
    vocabularies = cast(dict[str, Any], _registry()["vocabularies"])
    referenced = [
        name
        for name, vocabulary in vocabularies.items()
        if "reference" in vocabulary or "open_arm" in vocabulary
    ]
    assert "paper_evidence_reason_code" in referenced
    assert "doi_terminal_reason_code" in referenced
    for name in referenced:
        vocabulary = cast(dict[str, Any], vocabularies[name])
        assert "values" not in vocabulary or name == "doi_terminal_reason_code"
    open_arm = cast(dict[str, Any], vocabularies["doi_terminal_reason_code"])["open_arm"]
    assert open_arm["state"] == "quarantined"
    assert open_arm["reference"] == "quarantine_reason"


# --- criterion 3: the forbidden field list ----------------------------------------------------


def test_the_forbidden_list_is_the_whole_union_of_the_earlier_lists_and_the_designs() -> None:
    """Forty-eight names -- M1, M2 and M3's, plus the design's thirteen."""
    mine = set(cast(list[str], _registry()["forbidden_field_names"]))
    expected: set[str] = set()
    for earlier in ("m1_events.json", "m2_events.json", "m3_events.json"):
        expected |= set(cast(list[str], _read(earlier)["forbidden_field_names"]))
    expected |= DESIGN_FORBIDDEN
    assert mine == expected
    assert len(mine) == 48


def test_every_design_forbidden_name_is_refused_and_the_assertion_can_fail() -> None:
    """The direction that can fail: a name missing from M4's list fails this test."""
    mine = set(cast(list[str], _registry()["forbidden_field_names"]))
    assert DESIGN_FORBIDDEN <= mine
    missing = DESIGN_FORBIDDEN - mine
    assert not missing, f"M4's list does not refuse {sorted(missing)}"


# --- criterion 4: the two alert rows ---------------------------------------------------------


def _declared_counter_names() -> set[str]:
    return {str(row["counter"]["name"]) for row in _counter_rows()}


def _unresolvable_alert_rows(alerts: list[dict[str, Any]]) -> list[str]:
    """The alert rows whose input counter the registry does not declare."""
    declared = _declared_counter_names()
    return [str(row["id"]) for row in alerts if str(row["input_counter"]) not in declared]


def test_there_are_exactly_two_alert_rows_and_each_names_a_declared_counter() -> None:
    """The two rows the design fixes, each with its input counter."""
    alerts = cast(list[dict[str, Any]], _alerts()["alerts"])
    assert len(alerts) == 2
    assert {str(row["id"]) for row in alerts} == {"wait_long", "spend_cap_in_wait"}
    assert not _unresolvable_alert_rows(alerts)


def test_a_row_naming_an_undeclared_counter_is_reported() -> None:
    """The same check that passes the real rows reports a row naming an unknown counter."""
    synthetic = [
        {
            "id": "synthetic",
            "input_counter": "not_a_registered_counter",
        }
    ]
    assert _unresolvable_alert_rows(cast(list[dict[str, Any]], synthetic)) == ["synthetic"]


def test_the_two_alert_rows_read_the_one_counter_by_different_labels() -> None:
    """One counter, two inputs -- there is no twenty-fourth name."""
    alerts = cast(list[dict[str, Any]], _alerts()["alerts"])
    counters = {str(row["id"]): str(row["input_counter"]) for row in alerts}
    assert set(counters.values()) == {"wait_long_count"}
    labels = {str(row["id"]): cast(dict[str, str], row["input_labels"]) for row in alerts}
    assert labels["wait_long"] == {"reason_code": "wait_timeout"}
    assert labels["spend_cap_in_wait"] == {"reason_code": "spend_cap_reached"}
    vocabulary = cast(dict[str, Any], _registry()["vocabularies"])["wait_long_reason_code"]
    for row in alerts:
        value = str(cast(dict[str, str], row["input_labels"])["reason_code"])
        assert value in cast(list[str], vocabulary["values"])


# --- criterion 5: retention ------------------------------------------------------------------


def test_retraction_and_review_decision_are_never_pruned() -> None:
    """des:399: the two tables whose loss would change what a later run may say."""
    tables = cast(dict[str, Any], _read("retention.json")["m4_addition"])["tables"]
    for table in NEVER_PRUNED_TABLES:
        assert table in tables, f"{table} has no M4 retention entry"
        entry = cast(dict[str, Any], tables[table])
        assert entry["pruned"] is False, table
        assert "never pruned" in str(entry["rule"]), table
    # They are the only two that say so: every other M4 table has a horizon instead.
    permanent = {
        table
        for table, entry in cast(dict[str, Any], tables).items()
        if "never pruned" in str(entry["rule"])
    }
    assert permanent == set(NEVER_PRUNED_TABLES)
    for table, entry in cast(dict[str, Any], tables).items():
        if table not in NEVER_PRUNED_TABLES:
            assert entry["horizon"], f"{table} has no horizon"
            assert entry["pruned"] is True, table


def test_no_retention_rule_removes_the_two_permanent_tables() -> None:
    """No tier that could remove them names either table."""
    retention = _read("retention.json")
    for rule in cast(list[dict[str, Any]], retention["rules"]):
        target = str(rule.get("target", "")).lower()
        action = str(rule.get("action", "")).lower()
        removes = any(word in action for word in ("prune", "delete", "remove", "clear"))
        for table in NEVER_PRUNED_TABLES:
            assert not (removes and table in target), f"{rule['id']} would remove {table}"


# --- criterion 6: the export allowlist --------------------------------------------------------


def test_the_export_allowlist_edit_added_no_attribute() -> None:
    """The M4 edit is data only -- the attribute set is unchanged."""
    allowlist = _read("export_allowlist.json")
    ids = {str(row["id"]) for row in cast(list[dict[str, Any]], allowlist["attributes"])}
    assert ids == EXPORT_ATTRIBUTE_IDS_BEFORE_M4


def test_the_export_allowlist_pins_the_m4_registry() -> None:
    """The M4 registry and its design are named in the allowlist's documents."""
    documents = cast(dict[str, Any], _read("export_allowlist.json")["documents"])
    assert "m4_events" in documents
    assert str(documents["m4_events"]["file"]).endswith("m4_events.json")
    assert "m4_design" in documents


def test_the_export_allowlist_still_exports_logs_nothing_new() -> None:
    """applies_to names the span channels only; M4 adds no log export."""
    allowlist = _read("export_allowlist.json")
    assert cast(list[str], allowlist["applies_to"]) == ["span_attributes", "span_event_attributes"]


# --- the registry's own consistency ------------------------------------------------------------


def test_the_error_type_map_covers_the_failure_reason_vocabulary() -> None:
    """Every reason code M4 may write has exactly one class, and the class is admitted."""
    registry = _registry()
    error_type = cast(dict[str, Any], registry["error_type_for_reason"])["map"]
    reasons = set(cast(list[str], registry["vocabularies"]["failure_reason_code"]["values"]))
    classes = set(cast(list[str], registry["vocabularies"]["error_type"]["values"]))
    assert set(error_type) == reasons
    for reason, klass in cast(dict[str, str], error_type).items():
        assert klass in classes, f"{reason}: {klass} is outside the closed class vocabulary"


def test_every_log_field_is_admitted_by_the_log_record_schema() -> None:
    """A line's fields are the schema's properties; M4 adds none."""
    schema = _read("log_record.schema.json")
    properties = set(cast(dict[str, Any], schema["properties"]))
    for row in _rows():
        for field in cast(list[str], row.get("log_fields", [])):
            assert field in properties, f"{row['name']}: {field} is not a martes.log/1 property"


def test_no_m4_row_carries_a_forbidden_field_or_a_path() -> None:
    """The forbidden names and `path` never ride an M4 row."""
    forbidden = set(cast(list[str], _registry()["forbidden_field_names"]))
    for row in _rows():
        fields = set(cast(dict[str, Any], row.get("fields", {})))
        assert not fields & forbidden, f"{row['name']}: {sorted(fields & forbidden)}"
        assert "path" not in fields, row["name"]
        assert "path" not in set(cast(list[str], row.get("log_fields", []))), row["name"]
