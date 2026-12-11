"""``martes triage`` (plan S-48; DoD 4, 7, 9): the command line, the answer and the alerts.

Two kinds of test. The **parsing** tests are pure. The **run** tests execute the real command
(``martes.cli.triage.run``) over the offline ``world`` of the C-19 tests: a real store, audit chain,
gate over the toy policy tree, real fetch, dossier, rank, validate and render stages, and a scripted
daemon and source clients. Only the production service wiring is replaced (by those services); the
command, the result channel, the report files and the alert monitor are the product's own. No
daemon, network, port 11434 or credential is touched.

The request is a canary text: it must be in no result line, no report file, no window record and no
audit row.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from cli_support import config_support, run_cli

from martes.audit import read_rows
from martes.cli import triage
from martes.cli.triage import FLAG_KEYS, TriageArguments, parse_arguments, per_query_layer
from martes.config import ConfigInvalid, LoadedConfig
from martes.obs.alerts import WindowStore
from martes.orchestrate import SpendCapReached, TriageOptions
from martes.policy import load_policy_data
from martes.render import master_result_hash, parse_master_result

CANARY = "ZQCLITRIAGE5512"
REQUEST = f"{CANARY} find oxide dielectrics with a wide band gap"
CONFIG_KEYS = {"output.style", "output.format", "output.verbosity", "output.terminology_map"}

# ------------------------------------------------------------------------------ the parser


def test_the_flags_are_the_per_query_layer_and_the_options() -> None:
    parsed = parse_arguments(
        [
            "--style",
            "audit",
            "--format=md",
            "--preset",
            "oxide_dielectric",
            "--verbosity",
            "full",
            "--terminology=plain_language",
            "--budget-minutes",
            "2.5",
            "--answer-on-spend-cap",
            REQUEST,
        ]
    )

    assert parsed.request == REQUEST
    assert dict(parsed.per_query) == {
        "output.style": "audit",
        "output.format": "md",
        "rank.preset": "oxide_dielectric",
        "output.verbosity": "full",
        "output.terminology_map": "plain_language",
    }
    assert parsed.options == TriageOptions(budget_minutes=2.5, answer_on_spend_cap=True)


def test_the_flag_table_is_exactly_the_plan_s48_list() -> None:
    assert set(FLAG_KEYS) | {"--budget-minutes", "--answer-on-spend-cap"} == set(triage.FLAGS)
    assert set(triage.FLAGS) == {
        "--style",
        "--format",
        "--preset",
        "--verbosity",
        "--terminology",
        "--budget-minutes",
        "--answer-on-spend-cap",
    }


def test_a_request_alone_sets_no_layer_and_no_option() -> None:
    parsed = parse_arguments([REQUEST])

    assert (parsed.request, dict(parsed.per_query)) == (REQUEST, {})
    assert parsed.options == TriageOptions()
    assert per_query_layer([REQUEST]) == {}


def test_double_dash_ends_the_flags_so_a_request_may_start_with_a_dash() -> None:
    parsed = parse_arguments(["--style", "pi", "--", "--find wide gap oxides"])

    assert parsed.request == "--find wide gap oxides"
    assert dict(parsed.per_query) == {"output.style": "pi"}


@pytest.mark.parametrize(
    ("argv", "reason", "setting"),
    [
        ([], "request_missing", "cli.arguments"),
        (["   "], "request_missing", "cli.arguments"),
        ([REQUEST, f"{CANARY}two"], "request_multiple", "cli.arguments"),
        (["--nope", REQUEST], "argument_unknown", "cli.arguments"),
        (["--answer-on-spend-cap=yes", REQUEST], "argument_unknown", "cli.arguments"),
        ([REQUEST, "--style"], "argument_missing", "cli.arguments"),
        (["--style", "pi", "--style=audit", REQUEST], "argument_duplicate", "cli.arguments"),
        (
            ["--budget-minutes", "1", "--budget-minutes", "2", REQUEST],
            "argument_duplicate",
            "cli.arguments",
        ),
        (["--budget-minutes", f"{CANARY}x", REQUEST], "value_invalid", "cli.budget_minutes"),
    ],
)
def test_a_bad_command_line_is_a_closed_usage_error_that_echoes_nothing(
    argv: list[str], reason: str, setting: str
) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        parse_arguments(argv)

    error = caught.value
    assert (error.reason_code, error.key, error.exit_code) == (reason, setting, 6)
    assert CANARY not in str(error) and CANARY not in repr(error)


def test_the_parsed_arguments_have_no_repr_of_the_request() -> None:
    parsed = parse_arguments(["--style", "pi", REQUEST])

    assert isinstance(parsed, TriageArguments)
    assert CANARY not in repr(parsed) and CANARY not in str(parsed)


# --------------------------------------------------------------------------- the usage path


def test_the_command_refuses_a_missing_request_before_loading_the_configuration(
    tmp_path: Path,
) -> None:
    result = run_cli(tmp_path, ["triage"])

    assert result.returncode == 6
    (record,) = result.results()
    assert record["command"] == "usage"
    assert record["fields"]["reason_code"] == "request_missing"
    assert record["fields"]["setting"] == "cli.arguments"


def test_a_bad_flag_value_is_refused_in_the_per_query_layer_naming_the_key(
    tmp_path: Path,
) -> None:
    result = run_cli(tmp_path, ["triage", "--style", "loud", f"{CANARY} request"])

    assert result.returncode == 6
    (record,) = result.results()
    fields = record["fields"]
    assert fields["setting"] == "output.style" and fields["layer"] == "per_query"
    assert fields["reason_code"] == "value_invalid"
    assert CANARY.encode() not in result.stdout + result.stderr


def test_a_terminology_flag_takes_a_registered_name_never_a_path(tmp_path: Path) -> None:
    result = run_cli(tmp_path, ["triage", "--terminology", "/etc/passwd", f"{CANARY} request"])

    assert result.returncode == 6
    (record,) = result.results()
    assert record["fields"]["setting"] == "output.terminology_map"
    assert record["fields"]["layer"] == "per_query"
    assert b"/etc/passwd" not in result.stdout + result.stderr


def test_no_listener_on_the_daemon_port_is_exit_6_with_nothing_sent_and_no_text_kept(
    tmp_path: Path,
) -> None:
    """The real command over the real services, offline: the A9 bind check refuses before the
    daemon client exists, so nothing is sent anywhere; the request is in no file or line."""
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    data_dir = tmp_path / "data"
    site = (
        f'[deployment]\nprofile = "bare_host"\ndata_dir = "{data_dir}"\n'
        f'[audit]\nkey_file = "{tmp_path / "keys" / "audit.key"}"\n'
    )
    environ = config_support.base_environ(MARTES_OLLAMA_URL=f"http://127.0.0.1:{port}")

    result = run_cli(tmp_path, ["triage", REQUEST], environ=environ, site=site)

    assert result.returncode == 6
    (record,) = [r for r in result.results() if r["command"] == "triage"]
    assert record["fields"]["error_type"] == "ConfigInvalid"
    assert record["fields"]["reason_code"] == "daemon_listen_unverified"
    for path in [p for p in tmp_path.rglob("*") if p.is_file()]:
        assert CANARY.encode() not in path.read_bytes(), path
    assert CANARY.encode() not in result.stdout + result.stderr


# ------------------------------------------------------------------------------- the runs


@pytest.fixture
def services(world: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The command's one wiring seam: ``open_triage_services`` yields the offline services."""

    @asynccontextmanager
    async def offline(config: LoadedConfig, **_: object) -> AsyncIterator[Any]:
        yield world.services()

    monkeypatch.setattr(triage, "open_triage_services", offline)
    return world


def _records(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    return [json.loads(line) for line in lines]


def _run(
    argv: list[str], load_with: Callable[..., LoadedConfig], *, extra: str = ""
) -> tuple[int, LoadedConfig]:
    config = load_with(per_query_layer(argv), extra=extra)
    return triage.run(argv, config), config


def _reports(config: LoadedConfig, run_id: str) -> Path:
    return config.data_dir / "reports" / run_id


def test_a_terminal_run_writes_the_files_and_the_summary_and_one_line_per_render_line(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    code, config = _run([REQUEST], load_with)

    assert code == 0
    records = _records(capsys)
    summary = next(r for r in records if r["fields"].get("record") == "summary")
    fields = summary["fields"]
    assert (fields["status"], fields["exit_code"], fields["format"]) == ("complete", 0, "terminal")
    run_id = summary["run_id"]
    result_path = Path(fields["result_path"])
    report_path = Path(fields["report_path"])
    assert result_path == _reports(config, run_id) / "result.json"
    assert report_path == _reports(config, run_id) / "report.txt"
    assert fields["report_written"] is True
    # the one hash every render prints is the master-result file's
    master = parse_master_result(result_path.read_text(encoding="utf-8"))
    assert fields["master_result_hash"] == master_result_hash(master)
    assert master.run_id == run_id and fields["candidates"] == len(master.candidates) == 3
    # the terminal render is also on the result channel, line for line
    lines = [r["fields"] for r in records if r["fields"].get("record") == "line"]
    assert [ln["n"] for ln in lines] == list(range(1, len(lines) + 1))
    assert "\n".join(ln["text"] for ln in lines) == report_path.read_text(encoding="utf-8").rstrip(
        "\n"
    )
    assert fields["master_result_hash"][:12] in report_path.read_text(encoding="utf-8")


def test_the_report_files_are_private_and_never_overwritten(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    code, config = _run([REQUEST], load_with)
    summary = next(r for r in _records(capsys) if r["fields"].get("record") == "summary")
    folder = _reports(config, summary["run_id"])

    assert code == 0
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(folder.parent.stat().st_mode) == 0o700
    assert {p.name for p in folder.iterdir()} == {"result.json", "report.txt"}
    for path in folder.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    outcome_dir = triage._private_directory(folder.parent, folder.name)  # an existing one is fine
    with pytest.raises(FileExistsError):
        triage._write_private(outcome_dir / "result.json", "again")


def test_the_style_and_format_flags_choose_the_render_and_each_render_prints_its_hash(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    reports: dict[str, str] = {}
    for style in ("pi", "audit"):
        code, _ = _run(["--style", style, "--format", "md", REQUEST], load_with)
        summary = next(r for r in _records(capsys) if r["fields"].get("record") == "summary")
        assert code == 0 and summary["fields"]["style"] == style
        assert summary["fields"]["format"] == "md"
        report = Path(summary["fields"]["report_path"])
        assert report.name == "report.md"
        text = report.read_text(encoding="utf-8")
        assert summary["fields"]["master_result_hash"][:12] in text
        reports[style] = text
    assert reports["pi"] != reports["audit"]


def test_a_non_terminal_format_writes_no_line_records(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    code, _ = _run(["--format", "html", REQUEST], load_with)

    records = _records(capsys)
    assert code == 0
    assert [r for r in records if r["fields"].get("record") == "line"] == []
    summary = next(r for r in records if r["fields"].get("record") == "summary")
    assert Path(summary["fields"]["report_path"]).name == "report.html"


def test_the_per_query_layer_is_in_the_effective_configuration_and_its_hash(
    services: Any, load_with: Callable[..., LoadedConfig]
) -> None:
    plain = load_with({})
    flagged = load_with(per_query_layer(["--style", "audit", "--verbosity=brief", REQUEST]))

    assert flagged.snapshot.text("output.style") == "audit"
    assert flagged.snapshot.entries["output.style"].layer == "per_query"
    assert flagged.snapshot.text("output.verbosity") == "brief"
    assert flagged.snapshot.config_hash != plain.snapshot.config_hash
    assert "per_query" in flagged.snapshot.layers_present


def test_the_request_is_in_no_line_file_window_record_or_audit_row(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    code, config = _run([REQUEST], load_with)
    out = capsys.readouterr().out

    assert code == 0 and CANARY not in out
    for path in [p for p in config.data_dir.rglob("*") if p.is_file() and p.name != "martes.db"]:
        assert CANARY.encode() not in path.read_bytes(), path
    for row in read_rows(services.database, services.key):
        assert CANARY not in json.dumps(dict(row.fields), default=str)


def test_an_alert_observation_is_stored_for_the_run_with_its_spend_fraction(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    code, config = _run([REQUEST], load_with)
    summary = next(r for r in _records(capsys) if r["fields"].get("record") == "summary")

    (observation,) = WindowStore(config.data_dir).recent(5)
    master = parse_master_result(Path(summary["fields"]["result_path"]).read_text("utf-8"))
    cap = config.snapshot.real("spend.cap_per_run")
    assert code == 0
    assert observation.run_id == summary["run_id"]
    assert observation.spend_fraction == pytest.approx(master.coverage.spend_used / cap)
    assert observation.spend_fraction is not None and observation.spend_fraction > 0
    # the run's counters were measured from a baseline taken before it
    assert observation.typed_calls.get("martes", 0) >= 0


def test_a_policy_refusal_prints_the_fixed_text_exits_2_and_still_stores_an_observation(
    services: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
    orch: Any,
) -> None:
    services.daemon.classification = "dual_use"
    code, config = _run([REQUEST], load_with)

    (summary,) = [r for r in _records(capsys) if r["fields"].get("record") == "summary"]
    fixed = load_policy_data(orch.POLICY_FIXTURE).refusal("refusal.dual_use")
    fields = summary["fields"]
    assert code == 2 == fields["exit_code"]
    assert fields["status"] == "refused" and fields["category"] == "dual_use"
    assert fields["refusal_id"] == "refusal.dual_use" and fields["refusal_text"] == fixed.text
    assert not (config.data_dir / "reports").exists()
    assert services.daemon.remote_calls == 0
    rows = read_rows(services.database, services.key, run_id=summary["run_id"])
    assert [r.kind for r in rows] == ["request_refused"]
    (observation,) = WindowStore(config.data_dir).recent(5)
    assert observation.run_id == summary["run_id"] and observation.classified == 1
    assert dict(observation.refusals) == {"dual_use": 1}


def test_an_unavailable_classifier_is_exit_3_with_the_fixed_text(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    from martes.llm import ModelUnavailable

    services.daemon.classification = ModelUnavailable("classifier", "tag_absent")
    code, _ = _run([REQUEST], load_with)

    (summary,) = [r for r in _records(capsys) if r["fields"].get("record") == "summary"]
    assert code == 3 and summary["fields"]["reason_code"] == "classifier_unavailable"
    assert summary["fields"]["category"] == "classifier_unavailable"


def test_a_spend_cap_stop_raises_the_named_error_and_the_observation_says_the_cap_was_hit(
    services: Any, load_with: Callable[..., LoadedConfig]
) -> None:
    argv = [REQUEST]
    config = load_with(per_query_layer(argv), extra="[spend]\ncap_per_run = 0.0004\n")

    with pytest.raises(SpendCapReached):
        triage.run(argv, config)

    (observation,) = WindowStore(config.data_dir).recent(5)
    assert observation.spend_fraction == 1.0


def test_answer_on_spend_cap_is_a_partial_answer_exit_1(
    services: Any, load_with: Callable[..., LoadedConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["--answer-on-spend-cap", REQUEST]
    config = load_with(per_query_layer(argv), extra="[spend]\ncap_per_run = 0.0004\n")

    code = triage.run(argv, config)

    (summary,) = [r for r in _records(capsys) if r["fields"].get("record") == "summary"]
    assert code == 1 and summary["fields"]["status"] == "partial"
    assert summary["fields"]["exit_code"] == 1
    assert "spend_cap" in summary["fields"]["partial_reasons"]


def test_a_report_that_cannot_be_written_is_said_not_hidden_and_the_exit_code_stands(
    services: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> None:
        raise PermissionError("no write")

    monkeypatch.setattr(triage, "_write_private", refused)
    code, _ = _run([REQUEST], load_with)

    records = _records(capsys)
    summary = next(r for r in records if r["fields"].get("record") == "summary")
    assert code == 0
    assert summary["fields"]["report_written"] is False
    assert summary["fields"]["reason_code"] == "report_not_written"
    assert "result_path" not in summary["fields"]
    # the terminal render still reaches the user on the result channel
    assert [r for r in records if r["fields"].get("record") == "line"]


def test_the_command_waits_for_the_engine_lock_instead_of_failing(
    world: Any, load_with: Callable[..., LoadedConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wiring opens the production services with the default ``queue_wait_seconds`` (None:
    a second invocation waits its turn); it is not a flag at M1."""
    seen: dict[str, Any] = {}

    @asynccontextmanager
    async def spy(config: LoadedConfig, **kwargs: object) -> AsyncIterator[Any]:
        seen.update(kwargs)
        yield world.services()

    monkeypatch.setattr(triage, "open_triage_services", spy)
    argv = [REQUEST]
    triage.run(argv, load_with(per_query_layer(argv)))

    assert seen == {}


def test_the_reports_directory_is_refused_when_it_is_not_private(tmp_path: Path) -> None:
    folder = tmp_path / "reports"
    folder.mkdir(mode=0o755)
    os.chmod(folder, 0o755)  # noqa: S103 - a deliberately open directory, to be refused

    with pytest.raises(OSError):
        triage._private_directory(tmp_path, "reports")


def test_the_reports_directory_is_refused_when_it_is_a_symbolic_link(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.mkdir(mode=0o700)
    (tmp_path / "reports").symlink_to(target)

    with pytest.raises(OSError):
        triage._private_directory(tmp_path, "reports")
