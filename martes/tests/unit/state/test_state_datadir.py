"""The data directory: created 0700, existing directories judged, never repaired (T-5)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from martes.state import DataDirectoryUnsafe, prepare_data_directory
from martes.state.datadir import ensure_private_file


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def test_creates_the_directory_with_mode_0700_whatever_the_umask(tmp_path: Path) -> None:
    old = os.umask(0o000)
    try:
        directory = prepare_data_directory(tmp_path / "data")
    finally:
        os.umask(old)
    assert directory.root.is_dir()
    assert _mode(directory.root) == 0o700
    assert directory.db_path == directory.root / "martes.sqlite3"
    assert directory.lock_path == directory.root / "engine.lock"


def test_accepts_an_existing_private_directory_and_leaves_it_alone(tmp_path: Path) -> None:
    root = tmp_path / "data"
    root.mkdir(mode=0o700)
    marker = root / "kept.txt"
    marker.write_text("x")
    assert prepare_data_directory(root).root == root
    assert marker.read_text() == "x"


@pytest.mark.parametrize("mode", [0o755, 0o750, 0o705, 0o770, 0o777])
def test_refuses_an_existing_directory_open_to_group_or_others(tmp_path: Path, mode: int) -> None:
    root = tmp_path / "data"
    root.mkdir()
    os.chmod(root, mode)
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        prepare_data_directory(root)
    assert excinfo.value.reason_code == "data_dir_mode"
    assert _mode(root) == mode  # refused, not repaired


def test_refuses_a_symlink_a_file_and_a_relative_path(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        prepare_data_directory(link)
    assert excinfo.value.reason_code == "data_dir_symlink"

    plain = tmp_path / "plain"
    plain.write_text("x")
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        prepare_data_directory(plain)
    assert excinfo.value.reason_code == "data_dir_not_directory"

    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        prepare_data_directory(Path("relative/data"))
    assert excinfo.value.reason_code == "data_dir_not_absolute"


def test_refuses_a_missing_parent_without_creating_it(tmp_path: Path) -> None:
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        prepare_data_directory(tmp_path / "absent" / "data")
    assert excinfo.value.reason_code == "data_dir_parent_missing"
    assert not (tmp_path / "absent").exists()


def test_error_messages_are_fixed_text_without_the_path(tmp_path: Path) -> None:
    root = tmp_path / "secretish-name"
    root.mkdir()
    os.chmod(root, 0o755)  # noqa: S103 - a deliberately open directory, to be refused
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        prepare_data_directory(root)
    assert "secretish-name" not in str(excinfo.value)
    assert str(tmp_path) not in str(excinfo.value)


def test_private_file_created_0600_and_unsafe_files_refused(tmp_path: Path) -> None:
    created = tmp_path / "state.db"
    ensure_private_file(created)
    assert _mode(created) == 0o600
    ensure_private_file(created)  # an existing private file is accepted

    loose = tmp_path / "loose.db"
    loose.write_text("")
    os.chmod(loose, 0o644)
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        ensure_private_file(loose)
    assert excinfo.value.reason_code == "data_file_unsafe"

    target = tmp_path / "target.db"
    target.write_text("")
    link = tmp_path / "link.db"
    link.symlink_to(target)
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        ensure_private_file(link)
    assert excinfo.value.reason_code == "data_file_unsafe"
