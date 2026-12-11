"""The shared private-file helpers: a directory only the owner enters, files only the owner reads.

``triage`` and ``ask`` write their reports through these two functions. The tests pin the modes
they set, what they refuse, and that they never overwrite or follow a link.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from martes.cli import _private_files, triage
from martes.cli._private_files import private_directory, write_private


def test_a_new_directory_is_mode_0700(tmp_path: Path) -> None:
    folder = private_directory(tmp_path, "reports")

    assert folder == tmp_path / "reports"
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_an_existing_private_directory_is_accepted_and_left_as_it_was(tmp_path: Path) -> None:
    first = private_directory(tmp_path, "reports")
    (first / "kept").write_text("x", encoding="utf-8")

    assert private_directory(tmp_path, "reports") == first
    assert (first / "kept").read_text(encoding="utf-8") == "x"


@pytest.mark.parametrize("mode", [0o755, 0o750, 0o705, 0o770])
def test_a_directory_open_to_group_or_other_is_refused(tmp_path: Path, mode: int) -> None:
    folder = tmp_path / "reports"
    folder.mkdir()
    os.chmod(folder, mode)

    with pytest.raises(OSError, match="not a private directory"):
        private_directory(tmp_path, "reports")


def test_a_symbolic_link_in_place_of_the_directory_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.mkdir(mode=0o700)
    (tmp_path / "reports").symlink_to(target)

    with pytest.raises(OSError, match="not a private directory"):
        private_directory(tmp_path, "reports")


def test_a_file_in_place_of_the_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "reports").write_text("not a directory", encoding="utf-8")

    with pytest.raises(OSError, match="not a private directory"):
        private_directory(tmp_path, "reports")


def test_a_file_is_written_mode_0600_with_its_text(tmp_path: Path) -> None:
    path = tmp_path / "result.json"

    write_private(path, "héllo\n")

    assert path.read_text(encoding="utf-8") == "héllo\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_file_is_never_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "result.json"
    write_private(path, "first")

    with pytest.raises(FileExistsError):
        write_private(path, "second")

    assert path.read_text(encoding="utf-8") == "first"


def test_a_link_at_the_file_path_is_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    path = tmp_path / "result.json"
    path.symlink_to(target)

    with pytest.raises(OSError):  # noqa: PT011 - the refusal is the OS's (exists / loop)
        write_private(path, "text")

    assert not target.exists()


def test_the_triage_names_are_the_shared_functions_themselves() -> None:
    assert triage._private_directory is _private_files.private_directory
    assert triage._write_private is _private_files.write_private
    assert _private_files.__all__ == ["private_directory", "write_private"]
