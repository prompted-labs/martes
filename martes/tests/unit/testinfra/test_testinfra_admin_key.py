"""S-70-h1 offline tests: the admin-state audit key persists across sessions.

The S-70 admin state outlives one run, but its key was regenerated per session, so a second run
could not verify the first run's chain and failed closed (F-1, FU-M1-114). The drill now supplies
a key persisted at ``<state_root>/audit.key``, provisioned through the product's own
``provision_key``/``read_key_file``. These tests assert the harness *uses* those functions and
where the key lives; the product's own ``tests/unit/audit/test_audit_key.py`` already covers the
refusals they carry (mode, symlink, size, data directory).
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

import proving.runner.canary_env as canary_env
from capture.capture import STAGING_ROOT
from martes.audit import AuditKey, AuditKeyUnreadable, provision_key, read_key_file
from proving.runner.canary_env import persisted_admin_key

ADMIN_KEY_NAME = "audit.key"
EXACT_KEY_PATH = STAGING_ROOT / "S-70" / "admin-state" / ADMIN_KEY_NAME


def state_root(tmp_path: Path) -> Path:
    return tmp_path / "admin-state"


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_the_key_is_0600_in_a_0700_directory_outside_the_data_dir(tmp_path: Path) -> None:
    state = state_root(tmp_path)
    key = persisted_admin_key(state)
    key_file = state / ADMIN_KEY_NAME
    assert isinstance(key, AuditKey)
    assert key_file.is_file()
    assert mode_of(key_file) == 0o600
    assert mode_of(state) == 0o700
    assert (state / "data") not in key_file.resolve().parents
    assert not (state / "data").exists()  # only the key and its parent are created


def test_two_session_opens_read_the_same_key_and_never_regenerate_it(tmp_path: Path) -> None:
    state = state_root(tmp_path)
    first = persisted_admin_key(state)
    written = (state / ADMIN_KEY_NAME).read_bytes()
    second = persisted_admin_key(state)
    assert second.key_id == first.key_id
    assert (state / ADMIN_KEY_NAME).read_bytes() == written  # reused, never replaced


def test_the_resolver_routes_through_the_products_own_functions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = state_root(tmp_path)
    calls: list[tuple[str, Path, Path]] = []
    real_provision = provision_key
    real_read = read_key_file

    def spy_provision(key_file: Path, *, data_dir: Path) -> AuditKey:
        calls.append(("provision", key_file, data_dir))
        return real_provision(key_file, data_dir=data_dir)

    def spy_read(key_file: Path, *, data_dir: Path) -> AuditKey:
        calls.append(("read", key_file, data_dir))
        return real_read(key_file, data_dir=data_dir)

    monkeypatch.setattr(canary_env, "provision_key", spy_provision)
    monkeypatch.setattr(canary_env, "read_key_file", spy_read)
    persisted_admin_key(state)
    key_file, data_dir = state / ADMIN_KEY_NAME, state / "data"
    assert calls == [("provision", key_file, data_dir), ("read", key_file, data_dir)]


def test_the_inherited_check_refuses_a_key_inside_the_data_dir(tmp_path: Path) -> None:
    """The boundary the resolver inherits: the product refuses a key inside ``<state>/data``."""
    data_dir = state_root(tmp_path) / "data"
    inside = data_dir / ADMIN_KEY_NAME
    for call in (provision_key, read_key_file):
        with pytest.raises(AuditKeyUnreadable) as caught:
            call(inside, data_dir=data_dir)
        assert caught.value.reason_code == "key_file_in_data_dir"
    assert not data_dir.exists()


def test_the_key_never_reaches_the_process_environment(tmp_path: Path) -> None:
    state = state_root(tmp_path)
    before = dict(os.environ)
    persisted_admin_key(state)
    written = (state / ADMIN_KEY_NAME).read_text(encoding="ascii").strip()
    after = dict(os.environ)
    assert set(after) == set(before)
    assert all(written not in value for value in after.values())


def test_git_ignores_the_exact_admin_key_path() -> None:
    """The "never committed" property is a repo rule, not a promise: `git check-ignore` exits 0."""
    git = shutil.which("git")
    if git is None:
        pytest.skip("git not available")
    proc = subprocess.run(  # noqa: S603 - fixed argv, offline
        [git, "check-ignore", "-q", str(EXACT_KEY_PATH)],
        cwd=STAGING_ROOT.parent,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 128:
        pytest.skip("not a git work tree")
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    verbose = subprocess.run(  # noqa: S603 - fixed argv, offline
        [git, "check-ignore", "-v", str(EXACT_KEY_PATH)],
        cwd=STAGING_ROOT.parent,
        capture_output=True,
        check=False,
    )
    assert verbose.returncode == 0
    assert b".gitignore:" in verbose.stdout
