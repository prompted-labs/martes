"""S28-02 offline tests: the PT-3 real-key byte count (engine program + runner hook).

No docker command runs and no real key exists anywhere. The counting functions are exercised
in process with a CANARY value standing in for the key (the program itself refuses a canary;
the counting functions do not decide that). The hook is exercised with a recording runner that
returns a line produced by the product's own ``emit_result``.
"""

from __future__ import annotations

import contextlib
import io
import os
import sqlite3
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from martes.obs import emit_result
from proving.runner import (
    CANARY_CREDENTIALS,
    COMPOSE_FILE,
    REAL_KEY_FIELDS,
    REAL_KEY_OUTCOMES,
    SECRETS_FILE_VARIABLE,
    CanaryEnvironment,
    CommandResult,
    ComposeLauncher,
    RealKeyCount,
    RunnerRefused,
    parse_real_key_result,
    real_key_count,
)
from proving.runner.engine import prog_real_key_count as prog
from proving.runner.real_key import MAGIC, encode_frames, program_source, staging_files

SRC = Path(prog.__file__).resolve().parents[4] / "src"
SITE = {"MARTES_SITE_CONFIG": "/srv/martes/site.toml"}
BASE_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/Users/someone"}
NAME = "martes-20-run1-realkey-1"
IMAGE_ID = b"sha256:" + b"e" * 64


def result_line(fields: Mapping[str, Any], command: str = "real_key_count") -> bytes:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        emit_result(command, dict(fields))
    return out.getvalue().encode("utf-8")


COUNTED = {"outcome": "counted", "matches": 0, "frames": 4, "files": 9, "bytes": 1234}


class InputRecorder:
    def __init__(self, stdout: bytes = b"", returncode: int = 0) -> None:
        self.calls: list[tuple[tuple[str, ...], dict[str, str], bytes | None]] = []
        self.image_checks: list[str] = []
        self.stdout = stdout
        self.returncode = returncode

    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        *,
        input: bytes | None = None,  # noqa: A002
    ) -> CommandResult:
        if tuple(argv[1:3]) == ("image", "ls"):
            self.image_checks.append(argv[-1])
            return CommandResult(tuple(argv), 0, IMAGE_ID + b"\n", b"", 0.0, 0.0)
        self.calls.append((tuple(argv), dict(env), input))
        out = self.stdout if input is not None else b""
        code = self.returncode if input is not None else 0
        return CommandResult(tuple(argv), code, out, b"Container started\n", 0.0, 0.0)


def secrets_launcher(canary: CanaryEnvironment, runner: Any, tmp_path: Path) -> ComposeLauncher:
    return ComposeLauncher(
        canary,
        runner=runner,
        base_environ=BASE_ENV,
        passthrough=SITE,
        step_id="S-20",
        secrets_file=tmp_path / "never-created-secrets-file",
    )


def staging_tree(tmp_path: Path, content: bytes = b"run record") -> Path:
    staging = tmp_path / "staging" / "S-20" / "run1"
    (staging / "logs").mkdir(parents=True)
    (staging / "run_record.json").write_bytes(content)
    (staging / "logs" / "engine.log").write_bytes(b"line\n")
    return staging


# ---------------------------------------------------------------------- engine-side counting


def test_planted_value_in_a_frame_a_file_and_the_data_dir_counts_three(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    key = canary.value("MARTES_MP_KEY")
    staged = tmp_path / "staged.json"
    staged.write_bytes(b'{"x": "' + key.encode() + b'"}')
    data_dir = tmp_path / "data"
    (data_dir / "logs").mkdir(parents=True)
    (data_dir / "logs" / "martes.log").write_bytes(b"prefix " + key.encode() + b" suffix")
    (data_dir / "clean.txt").write_bytes(b"nothing here")
    frames = encode_frames([b"stdout without it", b"stderr " + key.encode()], [staged])
    scanner = prog.Scanner(prog.forms_of(key))
    counts = prog.Counts()
    prog.count_frames(io.BytesIO(frames), scanner, counts)
    prog.count_tree(str(data_dir), scanner, counts)
    assert counts.matches == 3
    assert counts.frames == 2
    assert counts.files == 3


def test_bytes_cover_every_frame_and_file(tmp_path: Path) -> None:
    key = "abcdefgh-ijklmnop"
    data_dir = tmp_path / "d"
    data_dir.mkdir()
    (data_dir / "a").write_bytes(b"12345")
    staged = tmp_path / "s"
    staged.write_bytes(b"123")
    counts = prog.Counts()
    scanner = prog.Scanner(prog.forms_of(key))
    prog.count_frames(io.BytesIO(encode_frames([b"1234567"], [staged])), scanner, counts)
    prog.count_tree(str(data_dir), scanner, counts)
    assert (counts.matches, counts.frames, counts.files, counts.bytes) == (0, 1, 2, 15)


def test_every_form_of_the_key_is_counted() -> None:
    key = 'mp/real"key+0123456789'
    forms = prog.forms_of(key)
    assert len(forms) == 3
    from capture.scrub import forms_of as capture_forms

    assert set(forms) == set(capture_forms(key))
    scanner = prog.Scanner(forms)
    data = b" | ".join(forms)
    assert scanner.count([data]) == (3, len(data))


def test_a_match_split_across_chunks_is_counted_once() -> None:
    key = "0123456789abcdefghij"
    scanner = prog.Scanner(prog.forms_of(key))
    data = b"xx" + key.encode() + b"yy" + key.encode()
    for cut in range(1, len(data)):
        assert scanner.count([data[:cut], data[cut:]])[0] == 2
    assert scanner.count([bytes([b]) for b in data])[0] == 2


def test_sqlite_content_is_counted_raw_and_through_the_dump(tmp_path: Path) -> None:
    key = "sqlite-planted-0123456789"
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    connection = sqlite3.connect(data_dir / "martes.db")
    connection.execute("create table t (v text)")
    connection.execute("insert into t values (?)", (key,))
    connection.commit()
    connection.close()
    counts = prog.Counts()
    prog.count_tree(str(data_dir), prog.Scanner(prog.forms_of(key)), counts)
    assert counts.matches >= 2 and counts.files == 1


def test_symlinks_are_not_followed(tmp_path: Path) -> None:
    key = "linked-0123456789abcdef"
    outside = tmp_path / "outside"
    outside.write_bytes(key.encode())
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "link").symlink_to(outside)
    counts = prog.Counts()
    prog.count_tree(str(data_dir), prog.Scanner(prog.forms_of(key)), counts)
    assert (counts.matches, counts.files) == (0, 0)


@pytest.mark.parametrize(
    ("key", "outcome"),
    [
        (None, "credential_absent"),
        ("", "credential_absent"),
        ("   ", "credential_absent"),
        ("CANARY-abcdefghijklmnopqrstuvwxyz0123456789", "credential_is_canary"),
        ("short", "credential_too_short"),
    ],
)
def test_program_refuses_a_key_it_cannot_count(key: str | None, outcome: str) -> None:
    got, fields = prog.count_all(key, io.BytesIO(MAGIC), [])
    assert got == outcome and fields["outcome"] == outcome
    assert [fields[n] for n in ("matches", "frames", "files", "bytes")] == [0, 0, 0, 0]


@pytest.mark.parametrize(
    "stdin",
    [
        b"",
        b"WRONG-MAGIC\n",
        MAGIC + b"x" + (0).to_bytes(8, "big"),
        MAGIC + b"s" + (10).to_bytes(8, "big") + b"short",
        MAGIC + b"s" + b"\x00\x00",
    ],
)
def test_malformed_frames_are_input_malformed(stdin: bytes, tmp_path: Path) -> None:
    got, fields = prog.count_all("a-real-looking-key-0123456789", io.BytesIO(stdin), [])
    assert got == "input_malformed"
    assert fields == {
        "outcome": "input_malformed",
        "matches": 0,
        "frames": 0,
        "files": 0,
        "bytes": 0,
    }


class _Credentials:
    def __init__(self, value: str | None) -> None:
        self._value = value

    def get(self, name: str) -> str | None:
        assert name == "MARTES_MP_KEY"
        return self._value


class _Config:
    def __init__(self, value: str | None) -> None:
        self.credentials = _Credentials(value)


def test_program_emits_exactly_one_line_with_exactly_the_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = "test-only-real-looking-0123456789ab"
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "f").write_bytes(b"clean")
    monkeypatch.setattr(prog, "load_config", lambda _sources: _Config(key))
    stdin = io.TextIOWrapper(io.BytesIO(encode_frames([b"stream"], [])))
    monkeypatch.setattr(sys, "stdin", stdin)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert prog.main(["--data-dir", str(data_dir)]) == 0
    stdout = out.getvalue().encode()
    assert stdout.count(b"\n") == 1
    assert key.encode() not in stdout
    fields = parse_real_key_result(stdout)
    assert set(fields) == REAL_KEY_FIELDS
    assert fields == {"outcome": "counted", "matches": 0, "frames": 1, "files": 1, "bytes": 11}


@pytest.mark.parametrize(
    "argv",
    [[], ["--data-dir"], ["--data-dir", "relative"], ["--other", "/x"], ["--data-dir", "/a", "x"]],
)
def test_program_fails_closed_with_no_output(argv: list[str], tmp_path: Path) -> None:
    proc = subprocess.run(  # noqa: S603 - the program under test, offline
        [sys.executable, "-c", program_source(), *argv],
        env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(SRC)},
        input=MAGIC,
        capture_output=True,
        timeout=60,
        check=False,
        cwd=tmp_path,
    )
    assert proc.returncode == 3
    assert proc.stdout == b"" and proc.stderr == b""


def test_program_is_standalone_engine_code() -> None:
    import ast

    tree = ast.parse(program_source())
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            roots.add((node.module or "").split(".")[0])
    assert roots <= set(sys.stdlib_module_names) | {"martes", "__future__"}


# ---------------------------------------------------------------------- the runner hook


def test_hook_runs_the_program_in_the_engine_with_frames_on_stdin(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    recorder = InputRecorder(result_line(COUNTED))
    staging = staging_tree(tmp_path)
    streams = [b"engine stdout", b"engine stderr", b"docker logs"]
    with secrets_launcher(canary, recorder, tmp_path) as launcher:
        count = real_key_count(
            launcher, name=NAME, streams=streams, staging=staging, receiver_ran=False
        )
        empty = str(launcher.interpolation_file)
    (run_argv, run_env, stdin), (rm_argv, _rm_env, rm_stdin) = recorder.calls
    names = [n for n in CANARY_CREDENTIALS if n != "MARTES_MP_KEY"]
    assert list(run_argv) == [
        "docker",
        "compose",
        "--env-file",
        empty,
        "-f",
        str(COMPOSE_FILE),
        "--progress",
        "quiet",
        "run",
        "--name",
        NAME,
        "-T",
        *[x for n in names for x in ("-e", n)],
        "engine",
        "python",
        "-c",
        program_source(),
        "--data-dir",
        "/var/lib/martes",
    ]
    assert run_env[SECRETS_FILE_VARIABLE] == str(tmp_path / "never-created-secrets-file")
    assert "MARTES_MP_KEY" not in run_env
    assert stdin == encode_frames(streams, staging_files(staging))
    assert rm_argv == ("docker", "rm", NAME) and rm_stdin is None
    assert recorder.image_checks == ["martes-engine:m0"]
    assert count == RealKeyCount(
        outcome="counted",
        matches=0,
        frames=4,
        files=9,
        bytes=1234,
        otlp_scanned=False,
        receiver_ran=False,
        stderr_bytes=len(b"Container started\n"),
    )
    assert count.clean


def test_hook_passes_otlp_dirs(canary: CanaryEnvironment, tmp_path: Path) -> None:
    recorder = InputRecorder(result_line(COUNTED))
    with secrets_launcher(canary, recorder, tmp_path) as launcher:
        count = real_key_count(
            launcher,
            name=NAME,
            streams=[b"s"],
            staging=staging_tree(tmp_path),
            receiver_ran=True,
            otlp_dirs=["/otlp-received"],
        )
    argv = recorder.calls[0][0]
    assert argv[-4:] == ("--data-dir", "/var/lib/martes", "--otlp-dir", "/otlp-received")
    assert count.otlp_scanned and count.clean


@pytest.mark.parametrize(
    ("fields", "receiver_ran", "otlp", "clean"),
    [
        (COUNTED, False, False, True),
        ({**COUNTED, "matches": 1}, False, False, False),
        ({**COUNTED, "frames": 0}, False, False, False),
        ({**COUNTED, "files": 0}, False, False, False),
        ({**COUNTED, "outcome": "credential_is_canary"}, False, False, False),
        ({**COUNTED, "outcome": "credential_absent"}, False, False, False),
        (COUNTED, True, False, False),
        (COUNTED, True, True, True),
    ],
)
def test_pt3_limb_holds_only_on_a_clean_complete_count(
    fields: dict[str, Any], receiver_ran: bool, otlp: bool, clean: bool
) -> None:
    count = RealKeyCount(
        outcome=fields["outcome"],
        matches=fields["matches"],
        frames=fields["frames"],
        files=fields["files"],
        bytes=fields["bytes"],
        otlp_scanned=otlp,
        receiver_ran=receiver_ran,
        stderr_bytes=0,
    )
    assert count.clean is clean
    assert count.as_data()["clean"] is clean


@pytest.mark.parametrize(
    "stdout",
    [
        b"",
        result_line(COUNTED) + result_line(COUNTED),
        result_line(COUNTED, command="other"),
        result_line({**COUNTED, "extra": 1}),
        result_line({k: v for k, v in COUNTED.items() if k != "bytes"}),
        result_line({**COUNTED, "outcome": "something_else"}),
        result_line({**COUNTED, "matches": True}),
        result_line({**COUNTED, "matches": -1}),
        result_line({**COUNTED, "matches": 1.0}),
        result_line(COUNTED) + b"not json\n",
    ],
)
def test_runner_refuses_any_other_line_shape(stdout: bytes) -> None:
    with pytest.raises(RunnerRefused) as caught:
        parse_real_key_result(stdout)
    assert caught.value.reason_code == "real_key_result_invalid"


def test_outcome_set_is_closed() -> None:
    assert frozenset(prog.OUTCOMES) == REAL_KEY_OUTCOMES
    assert prog.MAGIC == MAGIC


def test_nonzero_exit_is_refused_and_the_container_still_removed(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    recorder = InputRecorder(result_line(COUNTED), returncode=1)
    with secrets_launcher(canary, recorder, tmp_path) as launcher, pytest.raises(RunnerRefused):
        real_key_count(
            launcher, name=NAME, streams=[b"s"], staging=staging_tree(tmp_path), receiver_ran=False
        )
    assert recorder.calls[-1][0] == ("docker", "rm", NAME)


def test_hook_needs_a_secrets_launcher(canary: CanaryEnvironment, tmp_path: Path) -> None:
    launcher = ComposeLauncher(
        canary, runner=InputRecorder(), base_environ=BASE_ENV, step_id="S-20"
    )
    with launcher, pytest.raises(RunnerRefused) as caught:
        real_key_count(
            launcher, name=NAME, streams=[b"s"], staging=staging_tree(tmp_path), receiver_ran=False
        )
    assert caught.value.reason_code == "secrets_file_required"


def test_sensitive_staging_name_is_refused_unopened(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    staging = staging_tree(tmp_path)
    (staging / "copied.env").write_bytes(b"")
    recorder = InputRecorder(result_line(COUNTED))
    with (
        secrets_launcher(canary, recorder, tmp_path) as launcher,
        pytest.raises(RunnerRefused) as caught,
    ):
        real_key_count(launcher, name=NAME, streams=[b"s"], staging=staging, receiver_ran=False)
    assert caught.value.reason_code == "staging_sensitive_name"
    assert recorder.calls == []


@pytest.mark.parametrize("path", ["relative", "/x\nnewline"])
def test_engine_paths_must_be_absolute(
    path: str, canary: CanaryEnvironment, tmp_path: Path
) -> None:
    with (
        secrets_launcher(canary, InputRecorder(), tmp_path) as launcher,
        pytest.raises(RunnerRefused),
    ):
        real_key_count(
            launcher,
            name=NAME,
            streams=[],
            staging=staging_tree(tmp_path),
            receiver_ran=False,
            otlp_dirs=[path],
        )


def test_stdin_needs_a_stdin_invocation_and_an_input_runner(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    def plain(argv: Sequence[str], env: Mapping[str, str], timeout: float) -> CommandResult:
        return CommandResult(tuple(argv), 0, b"", b"", 0.0, 0.0)

    with secrets_launcher(canary, InputRecorder(), tmp_path) as launcher:
        no_stdin = launcher.run("engine", ["true"], name=NAME)
        with pytest.raises(RunnerRefused) as caught:
            launcher.execute_with_input(no_stdin, b"x")
        assert caught.value.reason_code == "stdin_not_requested"
    with secrets_launcher(canary, plain, tmp_path) as launcher:
        piped = launcher.run("engine", ["true"], name=NAME, stdin=True)
        assert "-T" in piped.argv
        with pytest.raises(RunnerRefused) as caught:
            launcher.execute_with_input(piped, b"x")
        assert caught.value.reason_code == "runner_lacks_stdin"
