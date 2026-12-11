"""``martes config show`` and the CLI start sequence, end to end in a child interpreter (S-04).

Pinned here: ``config show`` prints layer provenance, credential presence only and the
effective policy hash; a refused variable refuses startup naming the variable, never its value;
the audit key is not an environment credential (``MARTES_AUDIT_KEY`` is retired; the key comes
from ``audit.key_file``), so a weak or absent variable never refuses a start. Amendment 2:
every line on fd 1 is a valid ``martes.result/1`` or ``martes.log/1`` record and nothing
reaches fd 2.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

import pytest
from cli_support import CliResult, config_support, run_cli

from martes.config import CREDENTIAL_SET, KEYS, PROTECTED
from martes.obs.handlers import log_file_path
from martes.obs.schema import admitted_line_schema


def _container_site(tmp: Path) -> str:
    """The container profile with its data directory under ``tmp`` (never ``/var/lib``)."""
    return f'[deployment]\nprofile = "container"\ndata_dir = "{tmp / "data"}"\n'


def _container_env(**extra: str) -> dict[str, str]:
    env: dict[str, str] = config_support.base_environ(
        MARTES_OLLAMA_URL=config_support.CONTAINER_URL
    )
    env.update(extra)
    return env


def _assert_conforming(result: CliResult) -> None:
    assert result.stderr == b""
    for line in result.stdout.split(b"\n"):
        if line:
            assert admitted_line_schema(line) in ("martes.result/1", "martes.log/1"), line[:80]


def _summary(result: CliResult) -> dict[str, Any]:
    summaries = [r["fields"] for r in result.results() if r["fields"].get("record") == "summary"]
    assert len(summaries) == 1
    fields: dict[str, Any] = summaries[0]
    return fields


def _key_records(result: CliResult) -> dict[str, dict[str, Any]]:
    return {
        r["fields"]["setting"]: r["fields"]
        for r in result.results()
        if r["fields"].get("record") == "key"
    }


def test_config_show_prints_provenance_presence_and_policy_hash(tmp_path: Path) -> None:
    canaries = {name: "CANARY-" + secrets.token_hex(16) for name in CREDENTIAL_SET}
    env = _container_env(**canaries)
    site = _container_site(tmp_path) + "[log]\nbackups = 3\n"
    result = run_cli(
        tmp_path, ["config", "show"], environ=env, site=site, scientist='log_level = "warning"\n'
    )
    assert result.returncode == 0
    _assert_conforming(result)
    for value in canaries.values():
        assert value.encode() not in result.stdout
    summary = _summary(result)
    assert summary["profile"] == "container"
    assert summary["layers_present"] == "package,site,scientist"
    assert summary["daemon_endpoint_form"] == "host_gateway"
    assert summary["policy_hash_matches_package"] is True
    assert summary["effective_policy_hash"] == summary["package_policy_hash"]
    assert len(summary["effective_policy_hash"]) == 64
    assert len(summary["effective_config_hash"]) == 64
    for name in CREDENTIAL_SET:
        assert summary[f"{name.lower()}_present"] is True
    # Presence only: no field carries any part of a credential.
    for record in result.results():
        for value in record["fields"].values():
            if isinstance(value, str):
                assert "CANARY-" not in value
    keys = _key_records(result)
    # The two absent_unset probe keys (S-83) are the named exception: the package ships
    # neither value, so while no layer has set one, snapshot entries carry no key record and
    # config show prints nothing for it. The operator question they raise -- was the
    # cold-load reference supplied? -- is answered where it belongs, by doctor reading the
    # probe artifact (pre_load_refusal: not_measured when absent), not by printing null
    # entries here. Every other registered and protected key must print.
    unset_probe_keys = {
        "startup_probe.timeout_seconds",
        "startup_probe.cold_load_reference_ms",
    }
    assert set(keys) == (set(KEYS) | set(PROTECTED)) - unset_probe_keys
    assert keys["log.backups"]["value"] == 3
    assert keys["log_level"]["layer"] == "scientist"
    assert keys["log.max_bytes"]["layer"] == "package"
    assert keys["egress.zones"]["protected"] is True
    assert len(keys["egress.zones"]["value_sha256"]) == 64
    assert keys["egress.refused_addresses"]["site_may_extend"] is True
    assert summary["keys"] == len(keys)
    # The scientist layer set log_level to warning: the info event is not written.
    assert result.logs() == []


def test_the_site_flag_selects_the_named_layer_over_the_sources_argument(tmp_path: Path) -> None:
    # The child passes ``sources`` with its own site path; an explicit flag must win, so a host
    # without a writable ``/etc/martes`` can name the file it has.
    default_site = _container_site(tmp_path) + "[log]\nbackups = 3\n"
    flag_site = tmp_path / "flag_site.toml"
    flag_site.write_text(_container_site(tmp_path) + "[log]\nbackups = 7\n", encoding="utf-8")

    result = run_cli(
        tmp_path,
        ["--site", str(flag_site), "config", "show"],
        environ=_container_env(),
        site=default_site,
    )

    assert result.returncode == 0
    _assert_conforming(result)
    assert _key_records(result)["log.backups"]["value"] == 7


def test_the_site_flag_without_a_value_is_a_usage_error(tmp_path: Path) -> None:
    result = run_cli(tmp_path, ["--site"], environ=_container_env())

    assert result.returncode != 0
    _assert_conforming(result)
    (fields,) = [r["fields"] for r in result.results() if r.get("command") == "usage"]
    assert fields["reason_code"] == "argument_unknown"


def test_summary_reports_no_site_extension_by_default(tmp_path: Path) -> None:
    result = run_cli(
        tmp_path, ["config", "show"], environ=_container_env(), site=_container_site(tmp_path)
    )
    summary = _summary(result)
    assert summary["policy_hash_matches_package"] is True
    assert summary["site_extended"] is False and summary["site_unapplied_additions"] == 0


def test_summary_counts_site_blocklist_hosts_as_applied(tmp_path: Path) -> None:
    # The M0 gap is closed (S-91: the `web`/`acquire` zones enforce the
    # blocklist), so config show names the member as extended, shows the applied count under
    # site_added_count, and the unapplied fields stay in shape and read zero.
    site = _container_site(tmp_path) + '[egress]\nblocklist = ["blocked.example.org"]\n'
    result = run_cli(tmp_path, ["config", "show"], environ=_container_env(), site=site)
    assert result.returncode == 0
    summary = _summary(result)
    assert summary["site_extended"] is True
    assert summary["site_extended_members"] == "egress.blocklist"
    assert summary["site_added_count"] == 1
    assert summary["site_unapplied_additions"] == 0
    assert summary["site_unapplied_members"] == ""


def test_absent_credentials_report_false(tmp_path: Path) -> None:
    result = run_cli(
        tmp_path, ["config", "show"], environ=_container_env(), site=_container_site(tmp_path)
    )
    assert result.returncode == 0
    summary = _summary(result)
    assert summary["martes_audit_key_present"] is True
    assert summary["martes_mp_key_present"] is False
    assert summary["logfire_token_present"] is False
    # Container profile, default level info: C-23's log line shares stdout with the results.
    assert [r["event"] for r in result.logs()] == ["config_loaded"]


def test_site_extension_shows_a_policy_hash_differing_from_the_package_hash(tmp_path: Path) -> None:
    site = _container_site(tmp_path) + '[egress]\nrefused_addresses = ["198.51.100.0/24"]\n'
    result = run_cli(tmp_path, ["config", "show"], environ=_container_env(), site=site)
    assert result.returncode == 0
    summary = _summary(result)
    assert summary["policy_hash_matches_package"] is False
    assert _key_records(result)["egress.refused_addresses"]["layer"] == "package+site"


@pytest.mark.parametrize(
    "name",
    ["OLLAMA_HOST", "OPENAI_BASE_URL", "MARTES_OLLAMA_CLOUD_URL", "LOGFIRE_BASE_URL"],
)
def test_refused_variable_refuses_startup_naming_the_variable_only(
    tmp_path: Path, name: str
) -> None:
    marker = "CANARY-" + secrets.token_hex(16)
    result = run_cli(
        tmp_path,
        ["config", "show"],
        environ=_container_env(**{name: marker}),
        site=_container_site(tmp_path),
    )
    assert result.returncode == 6
    _assert_conforming(result)
    assert marker.encode() not in result.stdout
    (record,) = result.results()
    assert record["command"] == "config_show"
    fields = record["fields"]
    assert fields["status"] == "refused"
    assert fields["error_type"] == "EnvironmentRefused"
    assert fields["setting"] == f"env.{name}"
    assert fields["refused_variables"] == name
    assert fields["exit_code"] == 6
    assert fields["monitoring_class"] == "operational_alert"


@pytest.mark.parametrize(
    "value",
    [None, "", "short-but-random-9f2c", "placeholder-not-a-real-key"],
)
def test_the_retired_audit_variable_never_refuses_a_start(
    tmp_path: Path, value: str | None
) -> None:
    env = _container_env()
    if value is None:
        del env["MARTES_AUDIT_KEY"]
    else:
        env["MARTES_AUDIT_KEY"] = value
    result = run_cli(tmp_path, ["config", "show"], environ=env, site=_container_site(tmp_path))
    assert result.returncode == 0
    _assert_conforming(result)
    if value:
        leaked = value.encode() in result.stdout  # a bool: no value in a failure message
        assert not leaked


def test_an_audit_key_file_inside_the_data_directory_refuses_startup(tmp_path: Path) -> None:
    site = _container_site(tmp_path) + f'[audit]\nkey_file = "{tmp_path / "data" / "audit.key"}"\n'
    result = run_cli(tmp_path, ["config", "show"], environ=_container_env(), site=site)
    assert result.returncode == 6
    _assert_conforming(result)
    (record,) = result.results()
    assert record["fields"]["setting"] == "audit.key_file"
    assert record["fields"]["reason_code"] == "key_file_in_data_dir"


def test_scientist_setting_a_protected_member_refuses_startup(tmp_path: Path) -> None:
    scientist = "[telemetry]\nconsole = true\n"
    result = run_cli(
        tmp_path,
        ["config", "show"],
        environ=_container_env(),
        site=_container_site(tmp_path),
        scientist=scientist,
    )
    assert result.returncode == 6
    (record,) = result.results()
    assert record["fields"]["error_type"] == "ConfigLocked"
    assert record["fields"]["setting"] == "telemetry.console"
    assert record["fields"]["layer"] == "scientist"


def test_missing_policy_files_fail_closed(tmp_path: Path) -> None:
    empty = tmp_path / "no-policy"
    empty.mkdir()
    result = run_cli(
        tmp_path,
        ["config", "show"],
        environ=_container_env(),
        site=_container_site(tmp_path),
        policy_root=empty,
    )
    assert result.returncode == 6
    (record,) = result.results()
    assert record["fields"]["error_type"] == "ConfigInvalid"
    assert record["fields"]["reason_code"] == "policy_file_unreadable"


def test_bare_host_logs_to_the_capped_file_and_prints_only_results(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir(mode=0o700)
    os.chmod(data_dir, 0o700)
    site = f'[deployment]\nprofile = "bare_host"\ndata_dir = "{data_dir}"\n'
    result = run_cli(tmp_path, ["config", "show"], site=site)
    assert result.returncode == 0
    _assert_conforming(result)
    assert result.logs() == []
    assert _summary(result)["data_dir"] == str(data_dir)
    log = log_file_path(data_dir)
    lines = log.read_bytes().splitlines()
    assert lines and all(admitted_line_schema(line) == "martes.log/1" for line in lines)
    assert (log.stat().st_mode & 0o777) == 0o600


def test_bare_host_creates_a_missing_data_directory_0700(tmp_path: Path) -> None:
    data_dir = tmp_path / "missing"
    site = f'[deployment]\ndata_dir = "{data_dir}"\n'
    result = run_cli(tmp_path, ["config", "show"], site=site)
    assert result.returncode == 0
    _assert_conforming(result)
    assert (data_dir.stat().st_mode & 0o777) == 0o700
    assert log_file_path(data_dir).is_file()


def test_first_bare_host_run_creates_the_home_default(tmp_path: Path) -> None:
    result = run_cli(tmp_path, ["config", "show"])  # a fresh HOME: no ~/.local/share yet
    assert result.returncode == 0
    _assert_conforming(result)
    data_dir = tmp_path / "home" / ".local" / "share" / "martes"
    assert _summary(result)["data_dir"] == str(data_dir)
    assert (data_dir.stat().st_mode & 0o777) == 0o700


def test_site_data_directory_with_a_missing_parent_is_refused(tmp_path: Path) -> None:
    site = f'[deployment]\ndata_dir = "{tmp_path / "no-parent" / "data"}"\n'
    result = run_cli(tmp_path, ["config", "show"], site=site)
    assert result.returncode == 6
    _assert_conforming(result)
    (record,) = result.results()
    assert record["fields"]["status"] == "failed"
    assert record["fields"]["error_type"] == "DataDirectoryUnsafe"
    assert record["fields"]["reason_code"] == "data_dir_parent_missing"
    assert not (tmp_path / "no-parent").exists()


def test_unsafe_existing_data_directory_is_still_refused(tmp_path: Path) -> None:
    data_dir = tmp_path / "open"
    data_dir.mkdir()
    os.chmod(data_dir, 0o755)  # noqa: S103 - a deliberately open directory, to be refused
    site = f'[deployment]\ndata_dir = "{data_dir}"\n'
    result = run_cli(tmp_path, ["config", "show"], site=site)
    assert result.returncode == 6
    (record,) = result.results()
    assert record["fields"]["error_type"] == "DataDirectoryUnsafe"
    assert record["fields"]["reason_code"].startswith("data_dir_")
    assert (data_dir.stat().st_mode & 0o777) == 0o755  # never repaired
    assert not log_file_path(data_dir).exists()


@pytest.mark.parametrize("argv", [[], ["help"], ["--help"], ["-h"]])
def test_help_lists_only_working_commands(tmp_path: Path, argv: list[str]) -> None:
    result = run_cli(tmp_path, argv)
    assert result.returncode == 0
    _assert_conforming(result)
    (record,) = result.results()
    assert record["command"] == "help"
    # The command list is the working set: no ``ask``, ``review`` (M2 C-25 adds
    # ``ingest``, which is a working command and therefore belongs in the exact set).
    assert record["fields"]["commands"] == (
        "audit verify, config show, doctor, eval, ingest, triage"
    )


@pytest.mark.parametrize(
    ("argv", "reason"),
    [
        (["ask", "anything"], "command_unknown"),
        (["audit"], "command_unknown"),
        (["config"], "command_unknown"),
        (["config", "show", "--verbose"], "argument_unknown"),
    ],
)
def test_usage_errors_exit_6_without_echoing_arguments(
    tmp_path: Path, argv: list[str], reason: str
) -> None:
    result = run_cli(tmp_path, argv)
    assert result.returncode == 6
    _assert_conforming(result)
    (record,) = result.results()
    assert record["command"] == "usage"
    assert record["fields"]["reason_code"] == reason
    assert b"anything" not in result.stdout
    assert b"--verbose" not in result.stdout
