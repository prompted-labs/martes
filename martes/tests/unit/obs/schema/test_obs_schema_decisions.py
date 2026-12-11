"""The C-23 decision files: loadable, cited, internally consistent, matching the SDK (S-03a)."""

from __future__ import annotations

import dataclasses
import inspect
import re
from importlib.resources import files
from pathlib import PurePosixPath

import logfire
import pytest

from martes.obs.schema import (
    DECISION_FILES,
    advanced_options,
    citation_issues,
    export_attribute_allowed,
    export_name,
    export_resource_attributes,
    is_refused_environment_variable,
    iter_rules,
    load_decision,
    log_record_schema,
    redaction_patterns,
    send_decision,
    token_state,
)

SHA = "0123456789abcdef" * 4
# Credential-shaped test vectors are assembled at runtime: they are fakes, never real values.
FAKE = "Zq8" + "x" * 29


# --- every file ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(DECISION_FILES))
def test_every_decision_file_loads_and_every_rule_is_cited(name: str) -> None:
    document = load_decision(name)
    assert isinstance(document, dict)
    assert citation_issues(name) == []


def test_decision_files_with_rules_have_rules() -> None:
    for name in DECISION_FILES:
        if name not in ("log_record", "result_record"):
            assert len(list(iter_rules(load_decision(name)))) >= 3, name


def test_rule_ids_are_unique_within_each_file() -> None:
    for name in DECISION_FILES:
        ids = [rule["id"] for rule in iter_rules(load_decision(name))]
        assert len(ids) == len(set(ids)), name


def test_every_schema_property_cites_its_t8_line() -> None:
    for field, spec in log_record_schema()["properties"].items():
        assert re.search(r"\bT-8 L9[0-9]{2}\b", spec["description"]), field


def test_load_decision_returns_a_private_copy() -> None:
    first = load_decision("telemetry")
    first["send_decision"]["sentinel"] = "changed"
    assert load_decision("telemetry")["send_decision"]["sentinel"] != "changed"


def test_schema_package_holds_no_runtime() -> None:
    package = files("martes.obs.schema")
    for module in ("__init__.py", "decisions.py", "validator.py"):
        source = package.joinpath(module).read_text(encoding="utf-8")
        for forbidden in ("import logfire", "import logging", "from logging", "opentelemetry"):
            assert forbidden not in source, (module, forbidden)
        assert "excepthook" not in source, module


# --- redaction ----------------------------------------------------------------------------


def _redacts(text: str) -> set[str]:
    return {p.id for p in redaction_patterns() if p.regex.search(text)}


@pytest.mark.parametrize(
    ("pattern_id", "text"),
    [
        ("pattern_bearer_token", "Authorization: Bearer " + FAKE),
        ("pattern_basic_auth", "authorization: Basic " + "dXNlcjpwYXNz" + "d29yZA=="),
        ("pattern_jwt", "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10),
        ("pattern_logfire_write_token", "token pylf_v1_us_" + FAKE),
        (
            "pattern_private_key_block",
            "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
        ),
        ("pattern_secret_assignment", "api_key=" + FAKE),
        ("pattern_secret_assignment", '{"password": "' + FAKE + '"}'),
        ("pattern_url_userinfo", "https://user:" + FAKE + "@db.example.invalid/x"),
        ("pattern_email_address", "contact " + "someone" + "@" + "example.invalid"),
    ],
)
def test_credential_patterns_catch_their_shapes(pattern_id: str, text: str) -> None:
    assert pattern_id in _redacts(text)


@pytest.mark.parametrize(
    "text",
    [
        "stage_started embed_crops",
        "input_tokens=12 output_tokens=4 token_count=9",
        "reason_code=secret_missing",
        "basic configuration loaded",
        "prompt_sha256=" + SHA,
        "model_tag=glm-5.3-flash:cloud path=/v1/chat/completions",
        "run_id=01jdq3v7k2m9x8c4b6n5t0r1a2",
        "[redacted]",
    ],
)
def test_credential_patterns_spare_ordinary_log_content(text: str) -> None:
    assert _redacts(text) == set()


def test_replacement_and_registry_variables() -> None:
    rules = load_decision("redaction")
    assert rules["replacement"] == "[redacted]"
    names = rules["values"]["exact_values"]["variables"]
    assert {"MARTES_CONTACT_ADDRESS", "LOGFIRE_TOKEN", "MARTES_AUDIT_KEY"} <= set(names)
    assert rules["values"]["url_query"]["allowlisted_parameters"] == []
    denied = rules["headers"][0]["names"]
    assert all(name == name.lower() for name in denied)
    assert {"authorization", "cookie", "api-key", "x-api-key"} <= set(denied)


# --- telemetry policy ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "state", "send"),
    [
        (None, "absent", False),
        ("", "empty", False),
        ("   ", "empty", False),
        ("placeholder-not-a-real-key", "sentinel", False),
        (" placeholder-not-a-real-key\n", "sentinel", False),
        ("not-the-sentinel-" + FAKE, "present", True),
    ],
)
def test_send_decision_by_key_state(value: str | None, state: str, send: bool) -> None:
    assert token_state(value) == state
    row = send_decision(value)
    assert row["send_to_logfire"] is send
    assert (row["log_once_event"] == "telemetry_export_disabled") is (not send)


def test_send_decision_never_uses_if_token_present() -> None:
    policy = load_decision("telemetry")
    for row in policy["send_decision"]["states"]:
        assert isinstance(row["send_to_logfire"], bool)


def test_configure_arguments_are_explicit_and_exist_in_the_installed_sdk() -> None:
    policy = load_decision("telemetry")
    arguments = {row["argument"]: row for row in policy["configure_arguments"]}
    required = {
        "send_to_logfire",
        "token",
        "console",
        "data_dir",
        "config_dir",
        "additional_span_processors",
        "advanced",
    }
    assert required <= set(arguments)
    assert arguments["console"]["value"] is False
    assert arguments["inspect_arguments"]["value"] is False
    sdk_parameters = inspect.signature(logfire.configure).parameters
    assert set(arguments) <= set(sdk_parameters)
    assert "base_url" not in sdk_parameters  # IO-R4-01: it lives on AdvancedOptions
    assert "base_url" in {f.name for f in dataclasses.fields(logfire.AdvancedOptions)}


def test_sdk_version_matches_the_policy() -> None:
    assert logfire.VERSION == load_decision("telemetry")["sdk"]["version"]


def test_destination_targets_are_package_coded() -> None:
    destination = load_decision("telemetry")["destination"]
    targets = {row["target"]: row for row in destination["targets"]}
    assert set(targets) == {"logfire", "proving_receiver"}
    assert destination["default_target"] in targets
    assert targets["logfire"]["base_url"].startswith("https://")
    receiver = targets["proving_receiver"]
    assert receiver["requires_profile"] == "proving"
    assert receiver["base_url"] == f"http://{receiver['receiver_host']}:{receiver['receiver_port']}"


def test_sdk_directories_are_relative_distinct_and_contained() -> None:
    directories = load_decision("telemetry")["directories"]
    paths = [
        PurePosixPath(directories[k]["relative_path"]) for k in ("sdk_data_dir", "sdk_config_dir")
    ]
    assert paths[0] != paths[1]
    for path in paths:
        assert not path.is_absolute() and ".." not in path.parts
    assert all(directories[k]["mode"] == "0700" for k in directories)


@pytest.mark.parametrize(
    ("name", "refused"),
    [
        ("LOGFIRE_BASE_URL", True),
        ("LOGFIRE_SEND_TO_LOGFIRE", True),
        ("LOGFIRE_CONSOLE", True),
        ("LOGFIRE_CREDENTIALS_DIR", True),
        ("LOGFIRE_PYDANTIC_PLUGIN_RECORD", True),
        ("LOGFIRE_SOMETHING_NEW", True),
        ("LOGFIRE_TOKEN", False),
        ("LOGFIRE_API_KEY", False),
        ("MARTES_OLLAMA_URL", False),
    ],
)
def test_refused_logfire_switches(name: str, refused: bool) -> None:
    assert is_refused_environment_variable(name) is refused


def test_every_observed_sdk_switch_is_refused() -> None:
    rule = load_decision("telemetry")["environment"]["refused_at_startup"]
    assert "LOGFIRE_BASE_URL" in rule["observed_in_sdk_5_6_0"]
    assert all(is_refused_environment_variable(n) for n in rule["observed_in_sdk_5_6_0"])


def test_forbidden_instrumentation_calls_exist_in_the_sdk() -> None:
    for row in load_decision("telemetry")["instrumentation"]:
        for call in row["forbidden_calls"]:
            assert callable(getattr(logfire, call.removeprefix("logfire."))), call
    calls = {c for r in load_decision("telemetry")["instrumentation"] for c in r["forbidden_calls"]}
    assert "logfire.instrument_httpx" in calls


# --- export allowlist ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value", "on_event", "allowed"),
    [
        ("run_id", "01jdq3v7k2m9x8c4b6n5t0r1a2", False, True),
        ("run_id", "has spaces and text", False, False),
        ("stage", "embed_crops", False, True),
        ("reason_code", "daemon_unreachable", True, True),
        ("error_type", "DependencyUnavailable", True, True),
        ("error_type", "DependencyUnavailable", False, False),
        ("input_tokens", 12, False, True),
        ("input_tokens", "12", False, False),
        ("refusal_count", True, False, False),
        ("duration_ms", 41.5, False, True),
        ("duration_ms", -1, False, False),
        ("prompt_sha256", SHA, False, True),
        ("prompt_sha256", SHA.upper(), False, False),
        ("status_code", 200, False, True),
        ("status_code", 700, False, False),
        ("path", "/api/embed", False, True),
        ("path", "/api/embed?x=1", False, False),
        ("model_tag", "glm-5.3-flash:cloud", False, True),
        ("model_tag", ["glm-5.3-flash:cloud"], False, False),
        ("logfire.msg", "formatted message", False, False),
        ("exception.message", "boom", True, False),
        ("exception.stacktrace", "Traceback", True, False),
        ("request_text", "anything", False, False),
        ("audit_input_hash", SHA, False, False),
        ("http.request.header.authorization", "Bearer " + FAKE, False, False),
    ],
)
def test_export_allowlist(key: str, value: object, on_event: bool, allowed: bool) -> None:
    assert export_attribute_allowed(key, value, on_event=on_event) is allowed


def test_allowlist_defaults_to_drop_and_processor_runs_first() -> None:
    allowlist = load_decision("export_allowlist")
    assert allowlist["default_action"] == "drop"
    assert allowlist["exception_events"]["keep_keys"] == ["error_type", "reason_code"]
    assert allowlist["processor_order"]["position"] == "before every other span processor"


# --- retention and rotation ---------------------------------------------------------------


def test_sdk_data_dir_is_cleared_at_run_end() -> None:
    rules = {r["id"]: r for r in load_decision("retention")["rules"]}
    assert "end of each run" in rules["sdk_data_dir_cleared_at_run_end"]["when"]
    assert "before configure" in rules["sdk_dirs_emptied_before_configure"]["when"]


_SIZE = re.compile(r"^([1-9][0-9]*)m$")


def test_every_m0_compose_service_has_a_cap() -> None:
    rotation = load_decision("log_rotation")
    assert rotation["compose_driver"]["driver"] == "json-file"
    assert rotation["compose_driver"]["compress"] == "false"
    services = {row["service"]: row for row in rotation["compose_services"]}
    assert set(services) == {"engine", "qdrant", "otlp-receiver", "test-runner"}
    for row in services.values():
        match = _SIZE.match(row["max_size"])
        assert match, row
        assert row["max_size_bytes"] == int(match.group(1)) * 1024 * 1024
        assert row["max_file"].isdigit() and int(row["max_file"]) >= 1
    defaults = rotation["bare_host_file"]["package_defaults"]
    assert defaults["log.max_bytes"] > 0 and defaults["log.backups"] >= 1


# --- the recorded change (item 2) --------------------------------------------


def test_the_four_added_configure_arguments_are_off() -> None:
    policy = load_decision("telemetry")
    arguments = {row["argument"]: row for row in policy["configure_arguments"]}
    assert arguments["add_baggage_to_attributes"]["value"] is False
    assert arguments["metrics"]["value"] is False
    fields = {row["field"]: row for row in policy["advanced_options"]}
    assert fields["pending_spans"]["value"] is False
    assert fields["emit_configuration_span"]["value"] is False
    assert fields["log_record_processors"]["value"] == []
    sdk_fields = {f.name for f in dataclasses.fields(logfire.AdvancedOptions)}
    assert set(fields) <= sdk_fields


def test_advanced_options_build_a_real_sdk_object() -> None:
    options = advanced_options("http://otlp-receiver:4318")
    assert options == {
        "base_url": "http://otlp-receiver:4318",
        "pending_spans": False,
        "emit_configuration_span": False,
        "log_record_processors": [],
    }
    built = logfire.AdvancedOptions(**options)
    assert built.base_url == "http://otlp-receiver:4318"
    assert built.pending_spans is False


def test_no_otel_log_record_emitter_rule() -> None:
    rows = {r["id"]: r for r in load_decision("telemetry")["instrumentation"]}
    assert rows["no_otel_log_record_emitter"]["forbidden_calls"] == ["logfire.instrument_print"]


def test_resource_status_links_and_names_rules() -> None:
    allowlist = load_decision("export_allowlist")
    assert export_resource_attributes() == {"service.name": "martes"}
    assert allowlist["status"]["drop"] == "status_description"
    assert allowlist["links"]["drop"] == "every link attribute"
    assert export_name("embed_crops", "span") == "embed_crops"
    assert export_name("GET /api/embed", "span") == "span"
    assert export_name("exception", "event") == "exception"
    assert export_name("Exception raised", "event") == "event"
    assert export_name("a" * 97, "span") == "span"


def test_bare_host_log_path_and_modes() -> None:
    bare = load_decision("log_rotation")["bare_host_file"]
    path = PurePosixPath(bare["relative_path"])
    assert path == PurePosixPath("obs/logs/martes.log")
    assert not path.is_absolute() and ".." not in path.parts
    assert (bare["dir_mode"], bare["file_mode"]) == ("0700", "0600")
    sdk_dirs = load_decision("telemetry")["directories"]
    for key in ("sdk_data_dir", "sdk_config_dir"):
        sdk = PurePosixPath(sdk_dirs[key]["relative_path"])
        assert sdk not in path.parents
