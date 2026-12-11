"""Offline tests for ``deploy/host/check-listener.sh`` (plan S-51; A9; security ruling CP-S0 s.3).

No real ``lsof`` runs, no port is bound or contacted, and no daemon is touched. Each test puts a
fake ``lsof`` (a shell script that prints a fixture and exits with a chosen status) alone on
``PATH`` and runs the script under ``/bin/sh``. The checks:

* exit 0 only when every listener is on ``127.0.0.1`` or ``[::1]`` at the checked port;
* exit 1 for any non-loopback listener, including a wildcard, another interface, a name form,
  and a mixed listing;
* exit 2 (fail closed) for no listener, an lsof error or missing lsof, unparseable output and a
  bad port argument;
* the output names the condition only: no address, no port, no lsof line;
* the script holds no ``sudo``, no daemon command and no write outside stdout;
* the rule table in the script is the loopback set of the shared fixture file.

Run from ``martes/``: ``uv run pytest deploy/host/tests``.
"""

# ruff: noqa: S101  (pytest asserts; the repo-wide S101 exemption covers tests/ only)

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
SCRIPT = HERE.parent / "check-listener.sh"

# Output must carry no address: no dotted quad, no colon-hex group, no ":<digits>", no "[...]".
ADDRESS_SHAPES = (
    re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),
    re.compile(r"[0-9A-Fa-f]*:[0-9A-Fa-f]*:"),
    re.compile(r":\d"),
    re.compile(r"[\[\]*]"),
    re.compile(r"11434|8080"),
    re.compile(r"ollama|COMMAND|LISTEN"),
)

NON_LOOPBACK = "non-loopback listener present"
ALL_LOOPBACK = "all listeners on loopback"
NO_LISTENER = "listener check failed: no listener found"
LSOF_ERROR = "listener check failed: lsof error"
UNPARSEABLE = "listener check failed: unparseable lsof output"
BAD_PORT = "listener check failed: bad port argument"
NO_LSOF = "listener check failed: lsof not available"
BAD_ARGS = "listener check failed: bad arguments"


def print_file(path: Path) -> str:
    """Shell builtins only (PATH holds nothing but the fake lsof): print a file line by line."""
    return f'while IFS= read -r l; do printf "%s\\n" "$l"; done < "{path}"\n'


def run_script(
    tmp_path: Path,
    *,
    fixture: str | None,
    lsof_status: int = 0,
    args: tuple[str, ...] = (),
    lsof_present: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run the script with a fake ``lsof`` as the only program on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    if lsof_present:
        fake = bin_dir / "lsof"
        body = print_file(FIXTURES / fixture) if fixture is not None else ""
        fake.write_text(f"#!/bin/sh\n{body}exit {lsof_status}\n", encoding="utf-8")
        fake.chmod(0o755)
    return subprocess.run(  # noqa: S603 - fixed argv: the script under test, no shell
        ["/bin/sh", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env={"PATH": str(bin_dir)},
        cwd=tmp_path,
        timeout=30,
        check=False,
    )


def assert_condition_only(result: subprocess.CompletedProcess[str], expected: str) -> None:
    assert result.stdout == expected + "\n"
    assert result.stderr == ""
    for shape in ADDRESS_SHAPES:
        assert shape.search(result.stdout) is None, shape.pattern


CASES = [
    ("lsof_loopback_v4.txt", 0, 0, ALL_LOOPBACK),
    ("lsof_loopback_v4_v6.txt", 0, 0, ALL_LOOPBACK),
    ("lsof_wildcard.txt", 0, 1, NON_LOOPBACK),
    ("lsof_wildcard_v4.txt", 0, 1, NON_LOOPBACK),
    ("lsof_wildcard_v6.txt", 0, 1, NON_LOOPBACK),
    ("lsof_other_interface.txt", 0, 1, NON_LOOPBACK),
    ("lsof_mixed.txt", 0, 1, NON_LOOPBACK),
    ("lsof_name_form.txt", 0, 1, NON_LOOPBACK),
    ("lsof_nonloopback_and_garbage.txt", 0, 1, NON_LOOPBACK),
    ("lsof_loopback_and_garbage.txt", 0, 2, UNPARSEABLE),
    ("lsof_garbage.txt", 0, 2, UNPARSEABLE),
    ("lsof_header_only.txt", 0, 2, UNPARSEABLE),
    ("lsof_no_listen_state.txt", 0, 2, UNPARSEABLE),
    ("lsof_wrong_port.txt", 0, 2, UNPARSEABLE),
    ("lsof_empty.txt", 0, 2, UNPARSEABLE),
    ("lsof_empty.txt", 1, 2, NO_LISTENER),
    ("lsof_empty.txt", 2, 2, LSOF_ERROR),
    ("lsof_error_text.txt", 1, 2, LSOF_ERROR),
    ("lsof_loopback_v4.txt", 1, 2, LSOF_ERROR),
    ("lsof_loopback_v4.txt", 127, 2, LSOF_ERROR),
    ("lsof_wildcard.txt", 2, 2, LSOF_ERROR),
]


@pytest.mark.parametrize(("fixture", "status", "exit_code", "message"), CASES)
def test_lsof_listing_is_classified_and_reports_the_condition_only(
    tmp_path: Path, fixture: str, status: int, exit_code: int, message: str
) -> None:
    result = run_script(tmp_path, fixture=fixture, lsof_status=status)
    assert result.returncode == exit_code
    assert_condition_only(result, message)


def test_planted_non_loopback_listing_returns_1_and_prints_no_address(tmp_path: Path) -> None:
    result = run_script(tmp_path, fixture="lsof_other_interface.txt")
    assert result.returncode == 1
    assert_condition_only(result, NON_LOOPBACK)
    assert "192.0.2" not in result.stdout


def test_planted_lsof_error_returns_2(tmp_path: Path) -> None:
    result = run_script(tmp_path, fixture="lsof_error_text.txt", lsof_status=2)
    assert result.returncode == 2
    assert_condition_only(result, LSOF_ERROR)


def test_missing_lsof_fails_closed(tmp_path: Path) -> None:
    result = run_script(tmp_path, fixture=None, lsof_present=False)
    assert result.returncode == 2
    assert_condition_only(result, NO_LSOF)


def test_explicit_port_is_the_port_checked(tmp_path: Path) -> None:
    ok = run_script(tmp_path, fixture="lsof_loopback_port_8080.txt", args=("8080",))
    assert ok.returncode == 0
    assert_condition_only(ok, ALL_LOOPBACK)


def test_listing_for_another_port_than_the_one_checked_fails_closed(tmp_path: Path) -> None:
    # The 8080 listing is wrong for the default port: it must not pass as loopback.
    result = run_script(tmp_path, fixture="lsof_loopback_port_8080.txt")
    assert result.returncode == 2
    assert_condition_only(result, UNPARSEABLE)


@pytest.mark.parametrize("port", ["abc", "0", "65536", "123456", "-1", "1 2", "", "11434x"])
def test_bad_port_argument_fails_closed_before_lsof_runs(tmp_path: Path, port: str) -> None:
    result = run_script(tmp_path, fixture=None, lsof_present=False, args=(port,))
    assert result.returncode == 2
    assert_condition_only(result, BAD_PORT)


def test_extra_arguments_fail_closed(tmp_path: Path) -> None:
    result = run_script(tmp_path, fixture="lsof_loopback_v4.txt", args=("11434", "extra"))
    assert result.returncode == 2
    assert_condition_only(result, BAD_ARGS)


def test_script_asks_lsof_exactly_the_specified_question(tmp_path: Path) -> None:
    """The fake lsof records its argv; the script must call it once, as specified (A9)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "argv.log"
    fake = bin_dir / "lsof"
    body = f'printf "%s\\n" "$@" >> "{log}"\n' + print_file(FIXTURES / "lsof_loopback_v4.txt")
    fake.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
    fake.chmod(0o755)
    result = subprocess.run(  # noqa: S603 - fixed argv
        ["/bin/sh", str(SCRIPT), "7777"],
        capture_output=True,
        text=True,
        env={"PATH": str(bin_dir)},
        cwd=tmp_path,
        timeout=30,
        check=False,
    )
    assert result.returncode == 2  # the fixture is for 11434, not 7777: fails closed
    assert log.read_text(encoding="utf-8").split() == ["-nP", "-iTCP:7777", "-sTCP:LISTEN"]


def code_lines() -> list[str]:
    lines = []
    for raw in SCRIPT.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            lines.append(re.sub(r"\s#.*$", "", stripped))
    return lines


def test_script_has_no_sudo_no_daemon_command_and_no_file_write() -> None:
    code = "\n".join(code_lines())
    assert "sudo" not in code
    assert not re.search(r"\bollama\b", code)
    assert not re.search(r"\b(docker|curl|wget|nc)\b", code)
    # The only redirections allowed are to /dev/null (and the here-document that feeds the loop).
    redirections = re.findall(r"(?<![<])>{1,2}\s*([^\s;)\"]*)", code)
    assert set(redirections) <= {"/dev/null", "&1"}
    assert not re.search(r"\b(tee|mktemp|touch|rm|mv|cp)\b", code)


def test_script_is_executable_and_posix_sh() -> None:
    first = SCRIPT.read_text(encoding="utf-8").splitlines()[0]
    assert first == "#!/bin/sh"
    assert SCRIPT.stat().st_mode & 0o111


def load_address_cases() -> list[tuple[str, str]]:
    cases = []
    for raw in (FIXTURES / "address_cases.tsv").read_text(encoding="utf-8").splitlines():
        if not raw or raw.startswith("#"):
            continue
        name, _, klass = raw.partition("\t")
        cases.append((name, klass))
    return cases


EXPECTED = {
    "loopback": (0, ALL_LOOPBACK),
    "non_loopback": (1, NON_LOOPBACK),
    "unparseable": (2, UNPARSEABLE),
}


@pytest.mark.parametrize(("name", "klass"), load_address_cases())
def test_every_shared_fixture_address_is_classified_by_the_script(
    tmp_path: Path, name: str, klass: str
) -> None:
    header = "COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME"
    line = f"ollama  41001 user    3u  IPv4 0x1111111111111111      0t0  TCP {name} (LISTEN)"
    listing = tmp_path / "listing.txt"
    listing.write_text(f"{header}\n{line}\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "lsof"
    fake.write_text("#!/bin/sh\n" + print_file(listing), encoding="utf-8")
    fake.chmod(0o755)
    result = subprocess.run(  # noqa: S603 - fixed argv
        ["/bin/sh", str(SCRIPT)],
        capture_output=True,
        text=True,
        env={"PATH": str(bin_dir)},
        cwd=tmp_path,
        timeout=30,
        check=False,
    )
    exit_code, message = EXPECTED[klass]
    assert result.returncode == exit_code
    assert_condition_only(result, message)


def test_rule_table_in_the_script_is_the_loopback_set_of_the_shared_fixtures() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(r"^LOOPBACK_ADDRESSES='([^']*)'$", text, re.MULTILINE)
    assert match is not None
    table = {f"{address}:11434" for address in match.group(1).split()}
    fixtures = {name for name, klass in load_address_cases() if klass == "loopback"}
    assert table == fixtures
    assert table == {"127.0.0.1:11434", "[::1]:11434"}
