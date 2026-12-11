"""S-87: M2's event and counter registry (m2_events.json) and its retention rules, checked as data.

The registry is the contract the M2 emitters implement (G2 plan v7.1, step S-87). These tests
pin its shape: the ten stage events the plan lists, a snake_case log form that ``martes.log/1``
admits, closed vocabularies, one span per stage, ``run_id`` on every line, counters labelled
only by closed fields, the ``helper_query`` audit kind's three-key closed set, the web/acquire
egress line shape (``endpoint_id`` and ``reason_code``, never a ``path``), the robots ruling's
closed outcome class, the alert decision, the persisted-schema review for provider result text,
and the brief/inbox retention rules and their deletion order.

The review is mechanical: the test re-derives the declared names of every surface the registry
lists and asserts that no provider-result field reaches a persisted schema. The retention edit is
checked to be additive: the four M0 rules are byte-identical to the file S-87 found.
"""

from __future__ import annotations

import ast
import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any, cast

import pytest

from martes.audit.errors import AuditRowInvalid
from martes.audit.kinds import EnumField, IntField, KindSpec, StringField, validate_fields
from martes.obs.schema import validate_log_record
from martes.obs.schema.decisions import DECISION_FILES, citation_issues, load_decision

# The ten stage events the plan's S-87 block lists, in the plan's order.
PLAN_EVENTS = (
    "research_plan",
    "helper_query",
    "helper_fetch",
    "brief",
    "doi_verify",
    "oa_resolve",
    "acquire_fetch",
    "cas_write",
    "inbox_job",
    "spend_search",
)

FETCH_EVENTS = ("helper_fetch", "acquire_fetch")

# security/robots_policy.md §4: the closed outcome class, verbatim.
ROBOTS_STATUS_CLASSES = (
    "200",
    "4xx",
    "401/403",
    "429",
    "5xx",
    "timeout",
    "too_large",
    "redirects",
)

# security/robots_policy.md §1: the robots decision reason codes, verbatim.
ROBOTS_REASON_CODES = (
    "robots_disallowed",
    "robots_unreachable",
    "robots_auth_denied",
    "robots_rate_limited",
    "robots_crawl_delay_too_long",
)

# manifest row C3; G1 amendment 2 §3: the closed query-specific key set.
HELPER_QUERY_KEYS = ("provider", "query_id", "counts")

# The provider result fields the Brave ruling forbids in any persisted schema.
PROVIDER_RESULT_FIELDS = ("url", "title", "snippet", "extra_snippets")

# The tokens that make a declared name provider-shaped, for the exception list.
PROVIDER_TOKENS = ("url", "title", "snippet")

# The four M0 rules S-87 found, byte-identical: the retention edit is additive (plan A14).
M0_RETENTION_RULES = (
    {
        "id": "sdk_data_dir_cleared_at_run_end",
        "target": "telemetry_policy.json directories.sdk_data_dir",
        "action": "remove every entry inside the directory (the directory itself stays, mode 0700)",
        "when": "end of each run, on success and on failure (a finally path)",
        "source": [
            {
                "doc": "plan",
                "section": "S-03a",
                "line": 344,
                "quote": "SDK `data_dir` retention: cleared at the end of each run;",
            },
            {
                "doc": "verdicts",
                "section": "PO-R4-02",
                "line": 229,
                "quote": (
                    "state its retention, either cleared at run end or under `retention.logs_days`"
                ),
            },
            {
                "doc": "design",
                "section": "T-8",
                "line": 953,
                "quote": (
                    "the SDK's data (credentials) and configuration directories are set to empty,"
                    " package-controlled paths under the data directory"
                ),
            },
        ],
    },
    {
        "id": "sdk_dirs_emptied_before_configure",
        "target": "telemetry_policy.json directories.sdk_data_dir and directories.sdk_config_dir",
        "action": (
            "remove every entry inside each directory before logfire.configure, so leftovers of a"
            " crashed run are never read"
        ),
        "when": "start of each run, before configure",
        "rationale": (
            "Conservative reading of 'set to empty': a run that crashed before its end-of-run clear"
            " must not leave a credentials file or pyproject.toml for the next configure to read."
        ),
        "source": [
            {
                "doc": "design",
                "section": "T-8",
                "line": 953,
                "quote": (
                    "set to empty, package-controlled paths under the data directory, so no saved"
                    " credentials file and no `pyproject.toml` is read"
                ),
            }
        ],
    },
    {
        "id": "structured_logs_30_days_job_at_m6",
        "target": "martes.log/1 files and container logs",
        "action": (
            "size-capped rotation from M0 (log_rotation.json); the 30-day pruning job ships at M6"
            " (retention.logs_days)"
        ),
        "days": 30,
        "source": [
            {
                "doc": "design",
                "section": "T-5",
                "line": 773,
                "quote": (
                    "Structured logs: 30 days. The job ships at M6; size-capped rotation applies"
                    " from M0 in both profiles."
                ),
            }
        ],
    },
    {
        "id": "exported_telemetry_exporter_plan",
        "target": "spans exported to Logfire",
        "action": (
            "retained by the exporter's plan; only allowlisted attributes ever leave"
            " (export_allowlist.json)"
        ),
        "source": [
            {
                "doc": "design",
                "section": "T-5",
                "line": 775,
                "quote": "Exported telemetry: the exporter's plan, within the allowlist.",
            }
        ],
    },
)


def _load(name: str) -> dict[str, Any]:
    return cast(
        dict[str, Any],
        json.loads(files("martes.obs.schema").joinpath(name).read_text(encoding="utf-8")),
    )


def _registry() -> dict[str, Any]:
    return _load("m2_events.json")


def _events() -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], _registry()["events"])


def _event(name: str) -> dict[str, Any]:
    for row in _events():
        if row["log_event"] == name:
            return row
    raise AssertionError(f"no M2 event {name!r}")


def _vocabulary(name: str) -> tuple[str, ...]:
    entry = cast(dict[str, Any], _registry()["vocabularies"][name])
    return tuple(str(value) for value in entry["values"])


def _field_values(spec: dict[str, Any]) -> tuple[str, ...]:
    if "values" in spec:
        return tuple(str(value) for value in spec["values"])
    return _vocabulary(str(spec["values_from"]))


def _log_properties() -> dict[str, Any]:
    return cast(dict[str, Any], _load("log_record.schema.json")["properties"])


def _snake_pattern() -> re.Pattern[str]:
    log_schema = _load("log_record.schema.json")
    return re.compile(cast(str, log_schema["$defs"]["snake_case"]["pattern"]))


def _source_root() -> Path:
    return Path(__file__).resolve().parents[4] / "src" / "martes"


# --- the registry's shape -------------------------------------------------------------------


def test_the_ten_planned_events_are_present() -> None:
    assert tuple(row["log_event"] for row in _events()) == PLAN_EVENTS


def test_log_event_names_are_admitted_by_martes_log() -> None:
    snake = _snake_pattern()
    for row in _events():
        assert row["log_event"] == row["name"]
        assert snake.fullmatch(row["log_event"]), row["log_event"]


def test_every_field_has_a_closed_vocabulary_or_a_bounded_type() -> None:
    for row in _events():
        for name, spec in cast(dict[str, Any], row["fields"]).items():
            kind = spec["type"]
            assert kind in ("enum", "pattern", "number", "integer"), (row["log_event"], name)
            if kind == "enum":
                values = _field_values(cast(dict[str, Any], spec))
                assert values, (row["log_event"], name)
                assert len(values) == len(set(values)), (row["log_event"], name)
            if kind == "integer":
                assert spec.get("minimum") == 0, (row["log_event"], name)


def test_log_fields_are_declared_fields_and_admitted_by_martes_log() -> None:
    admitted = set(_log_properties())
    for row in _events():
        fields = cast(dict[str, Any], row["fields"])
        for name in cast(list[str], row["log_fields"]):
            assert name in fields, (row["log_event"], name)
            assert name in admitted, (row["log_event"], name)
        off_line = set(fields) - set(row["log_fields"])
        assert not off_line & admitted, (row["log_event"], sorted(off_line & admitted))


def test_no_forbidden_field_name_is_declared() -> None:
    forbidden = set(cast(list[str], _registry()["forbidden_field_names"]))
    for row in _events():
        fields = cast(dict[str, Any], row["fields"])
        assert not set(fields) & forbidden, row["log_event"]
        labels = cast(list[str], row["counter"]["labels"])
        assert not set(labels) & forbidden, row["log_event"]


def test_counters_are_named_after_their_event_and_labelled_by_closed_fields() -> None:
    for row in _events():
        counter = cast(dict[str, Any], row["counter"])
        assert counter["name"] == f"{row['log_event']}_count"
        fields = cast(dict[str, Any], row["fields"])
        labels = cast(list[str], counter["labels"])
        assert labels, row["log_event"]
        assert set(labels) <= set(fields), row["log_event"]
        for label in labels:
            spec = cast(dict[str, Any], fields[label])
            assert spec["type"] == "enum", (row["log_event"], label)
            assert _field_values(spec), (row["log_event"], label)


def test_the_error_type_map_is_derived_from_the_registry() -> None:
    derived: set[str] = set()
    for row in _events():
        fields = cast(dict[str, Any], row["fields"])
        line_fields = set(cast(list[str], row["log_fields"]))
        if {"reason_code", "error_type"} <= line_fields:
            derived |= set(_field_values(cast(dict[str, Any], fields["reason_code"])))
    mapping = cast(dict[str, Any], _registry()["error_type_for_reason"])["map"]
    assert set(mapping) == derived
    classes = set(_vocabulary("error_type"))
    for code, klass in mapping.items():
        assert klass in classes, (code, klass)


def test_m2_and_m1_never_disagree_on_a_shared_reason_code() -> None:
    m1 = cast(dict[str, Any], _load("m1_events.json")["error_type_for_reason"])["map"]
    m2 = cast(dict[str, Any], _registry()["error_type_for_reason"])["map"]
    for code, klass in m2.items():
        if code in m1:
            assert m1[code] == klass, code


def test_every_line_carries_run_id_and_one_span() -> None:
    base = cast(dict[str, Any], _registry()["base_fields"])
    admitted = set(_log_properties())
    assert base["run_id"] == "always"
    assert set(base) <= admitted
    for row in _events():
        assert row["stage"], row["log_event"]
        assert row["span"] == row["stage"], row["log_event"]


# --- the helper_query audit kind ------------------------------------------------------------


def _audit_kind() -> dict[str, Any]:
    return cast(dict[str, Any], _registry()["audit_kinds"]["helper_query"])


def _audit_spec() -> KindSpec:
    kind = _audit_kind()
    fields: dict[str, Any] = {}
    for name, spec in cast(dict[str, Any], kind["fields"]).items():
        kind_type = spec["type"]
        if kind_type == "enum":
            fields[name] = EnumField(_field_values(cast(dict[str, Any], spec)))
        elif kind_type == "pattern":
            fields[name] = StringField(str(spec["pattern"]), max_length=64)
        elif kind_type == "integer":
            fields[name] = IntField(minimum=int(spec.get("minimum", 0)))
        else:  # pragma: no cover - the registry has no other field type
            raise AssertionError(f"unknown audit field type {kind_type!r}")
    return KindSpec.of(str(kind["kind"]), **fields)


def test_the_helper_query_audit_row_has_exactly_three_keys() -> None:
    kind = _audit_kind()
    assert tuple(cast(list[str], kind["query_specific_keys"])) == HELPER_QUERY_KEYS
    assert set(cast(dict[str, Any], kind["fields"])) == set(HELPER_QUERY_KEYS)
    assert tuple(cast(list[str], kind["envelope"])) == (
        "ts",
        "run_id",
        "kind",
        "key_id",
        "seq",
        "fields",
    )


def test_a_helper_query_row_cannot_carry_a_path_or_provider_text() -> None:
    spec = _audit_spec()
    row = {"provider": "brave", "query_id": "0" * 32, "counts": 3}
    assert validate_fields(spec, row) == row
    for extra in ("path", "url", "title", "snippet", "query", "header", "body", "file_path"):
        with pytest.raises(AuditRowInvalid):
            validate_fields(spec, {**row, extra: "x"})
    with pytest.raises(AuditRowInvalid):
        validate_fields(spec, {**row, "query_id": "0" * 31})
    with pytest.raises(AuditRowInvalid):
        validate_fields(spec, {**row, "query_id": "A" * 32})
    with pytest.raises(AuditRowInvalid):
        validate_fields(spec, {**row, "query_id": "0" * 31 + "/"})
    with pytest.raises(AuditRowInvalid):
        validate_fields(spec, {**row, "counts": -1})
    with pytest.raises(AuditRowInvalid):
        validate_fields(spec, {**row, "provider": "materials-project"})


def test_the_provider_vocabulary_is_closed_and_carries_no_host() -> None:
    providers = _vocabulary("provider")
    assert providers == ("brave", "crossref", "openalex", "arxiv")
    for provider in providers:
        assert "/" not in provider
        assert "." not in provider


# --- the egress line shape ------------------------------------------------------------------


def test_the_robots_status_class_is_the_rulings_closed_enum() -> None:
    assert _vocabulary("robots_status_class") == ROBOTS_STATUS_CLASSES
    for name in FETCH_EVENTS:
        fields = cast(dict[str, Any], _event(name)["fields"])
        spec = cast(dict[str, Any], fields["robots_status_class"])
        assert spec["values_from"] == "robots_status_class"


def test_no_m2_line_carries_a_path() -> None:
    admitted = set(_log_properties())
    assert "path" in admitted  # the schema admits it, for daemon-zone lines only
    for row in _events():
        assert "path" not in cast(list[str], row["log_fields"]), row["log_event"]
        assert "path" not in cast(dict[str, Any], row["fields"]), row["log_event"]
    for name in FETCH_EVENTS:
        fields = cast(dict[str, Any], _event(name)["fields"])
        assert "endpoint_id" in fields
        assert "endpoint_id" in cast(list[str], _event(name)["log_fields"])


def test_the_web_and_acquire_egress_line_shape() -> None:
    egress = cast(dict[str, Any], _registry()["egress"])
    assert set(cast(list[str], egress["zones"])) == {"web", "acquire"}
    assert set(cast(list[str], egress["line_fields"])) == {"endpoint_id", "reason_code"}
    assert "path" in cast(list[str], egress["never_line_fields"])
    assert set(cast(list[str], egress["reason_codes"])) == set(ROBOTS_REASON_CODES)
    assert set(cast(list[str], egress["reason_codes"])) <= set(_vocabulary("failure_reason_code"))


# --- the alert decision ---------------------------------------------------------------------


def test_the_alert_decision_is_none_with_a_reason() -> None:
    alerts = cast(dict[str, Any], _registry()["alerts"])
    assert alerts["decision"] == "none"
    assert len(str(alerts["reason"])) > 40
    assert "egress" in str(alerts["reason"])
    m1_alerts = _load("m1_alerts.json")
    ids = {str(row["id"]) for row in cast(list[dict[str, Any]], m1_alerts["alerts"])}
    assert "egress_denials" in ids


# --- the persisted-schema review ------------------------------------------------------------


def _python_declared_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for statement in node.body:
                if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
                    names.add(statement.target.id)
    return names


def _ddl_column_names(text: str) -> set[str]:
    names: set[str] = set()
    create = re.compile(r"CREATE TABLE(?: IF NOT EXISTS)?\s+[^\s(]*\s*\(", re.IGNORECASE)
    for match in create.finditer(text):
        start = match.end()
        depth = 1
        index = start
        while index < len(text) and depth:
            if text[index] == "(":
                depth += 1
            elif text[index] == ")":
                depth -= 1
            index += 1
        for line in text[start:index].splitlines():
            column = re.match(r"\s*([a-z][a-z0-9_]*)\s+(?:TEXT|INTEGER|REAL|BLOB)\b", line)
            if column:
                names.add(column.group(1))
    return names


def _json_property_names(node: object) -> set[str]:
    names: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "properties" and isinstance(value, dict):
                names.update(str(name) for name in value)
            names.update(_json_property_names(value))
    elif isinstance(node, list):
        for item in node:
            names.update(_json_property_names(item))
    return names


def _registry_declared_names(document: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for row in cast(list[dict[str, Any]], document.get("events", [])):
        names.update(cast(dict[str, Any], row["fields"]))
        counter = row.get("counter")
        if isinstance(counter, dict):
            names.update(cast(list[str], counter["labels"]))
    names.update(cast(dict[str, Any], document.get("vocabularies", {})))
    for kind in cast(dict[str, Any], document.get("audit_kinds", {})).values():
        names.update(cast(dict[str, Any], kind["fields"]))
    for rule in cast(list[dict[str, Any]], document.get("rules", [])):
        names.add(str(rule["id"]))
    return names


def _declared_names(path: Path) -> set[str]:
    if path.suffix == ".py":
        text = path.read_text(encoding="utf-8")
        return _python_declared_names(path) | _ddl_column_names(text)
    document = cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    if "events" in document or "rules" in document:
        return _registry_declared_names(document)
    return _json_property_names(document)


def _reviewed_names(reviewed: dict[str, Any]) -> dict[str, set[str]]:
    collected: dict[str, set[str]] = {}
    for entry in cast(list[dict[str, Any]], reviewed["surfaces_reviewed"]):
        names: set[str] = set()
        for relative in cast(list[str], entry["files"]):
            names |= _declared_names(_source_root() / relative.removeprefix("src/martes/"))
        collected[str(entry["surface"])] = names
    return collected


def test_the_persisted_schema_review_finds_no_provider_result_field() -> None:
    review = cast(dict[str, Any], _registry()["provider_text_review"])
    assert tuple(cast(list[str], review["forbidden_field_names"])) == PROVIDER_RESULT_FIELDS
    collected = _reviewed_names(review)
    declared: dict[str, set[str]] = {}
    for exception in cast(list[dict[str, Any]], review["exceptions"]):
        assert exception["kind"], exception
        assert len(str(exception["why"])) > 40, exception
        for surface in cast(list[str], exception["surfaces"]):
            declared.setdefault(surface, set()).update(str(field) for field in exception["fields"])
    exact = set(PROVIDER_RESULT_FIELDS)
    for surface, names in collected.items():
        shaped = {name for name in names if any(token in name.lower() for token in PROVIDER_TOKENS)}
        assert shaped <= declared.get(surface, set()), (
            surface,
            sorted(shaped - declared.get(surface, set())),
        )
    for surface, fields in declared.items():
        assert surface in collected, surface
        assert fields <= collected[surface], (surface, sorted(fields - collected[surface]))
    carriers = {surface for surface, names in collected.items() if names & exact}
    declared_carriers = {surface for surface, fields in declared.items() if fields & exact}
    assert carriers == declared_carriers
    kinds = {
        str(exception["kind"])
        for exception in cast(list[dict[str, Any]], review["exceptions"])
        if set(cast(list[str], exception["fields"])) & exact
    }
    assert kinds == {"in_memory_type"}


# --- retention ------------------------------------------------------------------------------


def _retention() -> dict[str, Any]:
    return load_decision("retention")


def test_the_retention_edit_is_additive() -> None:
    rules = cast(list[dict[str, Any]], _retention()["rules"])
    assert tuple(rules)[: len(M0_RETENTION_RULES)] == M0_RETENTION_RULES
    # S-05 (M3) appends two rules of its own (the stage rows and the stage spend); V11 appends
    # the mapping-log rule (term_mapping_log_is_never_pruned). Every edit is an append.
    assert len(rules) == len(M0_RETENTION_RULES) + 8
    assert len({str(rule["id"]) for rule in rules}) == len(rules)


def test_the_brief_and_inbox_retention_rules_are_pinned() -> None:
    rules = {str(rule["id"]): rule for rule in cast(list[dict[str, Any]], _retention()["rules"])}
    brief = rules["m2_brief_rows_are_product_records"]
    assert brief["days"] == 90
    assert "product record" in str(brief["action"])
    inbox = rules["m2_inbox_rows_outlive_run_rows"]
    assert inbox["days"] == 90
    assert "M3" in str(inbox["action"])
    order = rules["m2_deletion_order"]
    steps = cast(list[dict[str, Any]], order["order"])
    assert [step["step"] for step in steps] == [1, 2, 3, 4, 5]
    classes = [str(step["class"]) for step in steps]
    assert classes == [
        "structured logs",
        "brief rows",
        "run rows",
        "inbox rows",
        "evidence rows",
    ]
    assert all(step["after"] for step in steps)
    never = rules["m2_helper_query_audit_rows_are_never_pruned"]
    assert "never pruned" in str(never["action"])
    retained = rules["m2_provider_text_is_never_retained"]
    assert "never_retained" in str(retained["id"])


def test_the_retention_citations_still_validate() -> None:
    assert citation_issues("retention") == []


def test_the_m2_registry_does_not_touch_the_m1_registry() -> None:
    m1 = _load("m1_events.json")
    assert m1["policy"] == "martes.m1-events/1"
    assert _registry()["policy"] == "martes.m2-events/1"
    m1_names = {str(row["log_event"]) for row in cast(list[dict[str, Any]], m1["events"])}
    assert not m1_names & set(PLAN_EVENTS)
    assert "m2_events.json" not in DECISION_FILES.values()


def test_an_emitted_line_from_the_registry_validates() -> None:
    for row in _events():
        record: dict[str, Any] = {
            "ts": "2026-12-03T00:00:00.000Z",
            "level": "info",
            "component": "martes.research",
            "event": row["log_event"],
            "schema": "martes.log/1",
            "run_id": "m2run",
            "stage": row["stage"],
        }
        for name in cast(list[str], row["log_fields"]):
            if name == "duration_ms":
                record[name] = 12.5
            elif name == "reason_code":
                record[name] = "dependency_unavailable"
            elif name == "error_type":
                record[name] = "DependencyUnavailable"
            elif name == "endpoint_id":
                record[name] = "egress-host"
        assert validate_log_record(record) == [], row["log_event"]
