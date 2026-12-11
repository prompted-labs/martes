"""The audit key: key id derived, keyed hash keyed, secret never shown or serialised."""

from __future__ import annotations

import copy
import logging
import os
import pickle
import re
import stat
import threading
from pathlib import Path

import pytest

from martes.audit import (
    AuditKey,
    AuditKeyInvalid,
    AuditKeyMissing,
    AuditKeyUnreadable,
    provision_key,
    read_key_file,
)
from martes.audit import key as key_module

KEY_TEXT = "audit-key-for-unit-tests-0123456789"
OTHER_KEY_TEXT = "a-different-audit-key-9876543210"


def test_the_keyed_hash_changes_with_the_key() -> None:
    a, b = AuditKey(KEY_TEXT), AuditKey(OTHER_KEY_TEXT)
    data = b"the same input"
    assert a.keyed_hash(data) == a.keyed_hash(data)  # deterministic under one key
    assert a.keyed_hash(data) != b.keyed_hash(data)  # a different key, a different hash
    assert a.keyed_hash(data) != a.keyed_hash(b"another input")
    assert len(a.keyed_hash(data)) == 64
    assert AuditKey(KEY_TEXT).keyed_hash(data) == a.keyed_hash(data)  # same key, new instance


def test_the_keyed_hash_is_not_a_plain_digest_of_the_input() -> None:
    import hashlib

    data = b"input"
    assert AuditKey(KEY_TEXT).keyed_hash(data) != hashlib.sha256(data).hexdigest()


def test_the_key_id_identifies_the_key_without_revealing_it() -> None:
    a, b = AuditKey(KEY_TEXT), AuditKey(OTHER_KEY_TEXT)
    assert a.key_id == AuditKey(KEY_TEXT).key_id
    assert a.key_id != b.key_id
    assert len(a.key_id) == 16
    assert all(c in "0123456789abcdef" for c in a.key_id)
    assert KEY_TEXT not in a.key_id
    assert AuditKey(KEY_TEXT.encode()).key_id == a.key_id  # text and bytes are one key


def test_the_secret_is_in_no_text_form_of_the_key() -> None:
    key = AuditKey(KEY_TEXT)
    for text in (repr(key), str(key), f"{key}", f"{key!r}"):
        assert KEY_TEXT not in text
        assert key.key_id in text
    assert not hasattr(key, "__dict__")  # slots only: nothing a vars() or a dump would list


def test_the_key_cannot_be_serialised_or_copied() -> None:
    key = AuditKey(KEY_TEXT)
    for attempt in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            attempt(key)


@pytest.mark.parametrize("bad", ["", b"", None, 123, ["x"]])
def test_an_empty_or_non_text_key_is_refused(bad: object) -> None:
    with pytest.raises(AuditKeyInvalid) as excinfo:
        AuditKey(bad)  # type: ignore[arg-type]
    assert excinfo.value.reason_code == "audit_key_invalid"


# --- the key file: generated on first use, 0600, outside the data directory (A10, NQ-7) ------


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    path = tmp_path / "data"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    return tmp_path / "config" / "audit.key"


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def secret_text(path: Path) -> str:
    return path.read_text(encoding="ascii").strip()


def test_first_use_generates_a_256_bit_key_into_a_0600_file(key_file: Path, data_dir: Path) -> None:
    assert not key_file.exists()
    key = provision_key(key_file, data_dir=data_dir)
    assert mode_of(key_file) == 0o600
    assert mode_of(key_file.parent) == 0o700  # a missing directory is created owner-only
    assert re.fullmatch(r"[0-9a-f]{64}\n", key_file.read_text(encoding="ascii"))  # 32 bytes
    assert key.key_id == AuditKey(bytes.fromhex(secret_text(key_file))).key_id
    assert [p.name for p in key_file.parent.iterdir()] == ["audit.key"]  # no temporary left


def test_the_key_comes_from_the_csprng_and_is_32_bytes(
    key_file: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[int] = []
    real = key_module.secrets.token_bytes

    def spy(n: int) -> bytes:
        asked.append(n)
        return real(n)

    monkeypatch.setattr(key_module.secrets, "token_bytes", spy)
    provision_key(key_file, data_dir=data_dir)
    assert 32 in asked
    other = key_file.with_name("second.key")
    assert (
        provision_key(other, data_dir=data_dir).key_id
        != read_key_file(key_file, data_dir=data_dir).key_id
    )  # fresh entropy each time


def test_a_second_use_loads_the_same_key_and_never_rewrites_it(
    key_file: Path, data_dir: Path
) -> None:
    first = provision_key(key_file, data_dir=data_dir)
    before = key_file.read_bytes(), key_file.stat().st_ino
    second = provision_key(key_file, data_dir=data_dir)
    assert second.key_id == first.key_id
    assert (key_file.read_bytes(), key_file.stat().st_ino) == before
    assert read_key_file(key_file, data_dir=data_dir).key_id == first.key_id


def test_the_key_never_reaches_any_captured_stream(
    key_file: Path,
    data_dir: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG):
        key = provision_key(key_file, data_dir=data_dir)
        provision_key(key_file, data_dir=data_dir)
        read_key_file(key_file, data_dir=data_dir)
        repr(key)
        str(key)
    secret = secret_text(key_file)
    out, err = capsys.readouterr()
    haystack = out + err + caplog.text + repr([r.__dict__ for r in caplog.records])
    assert secret not in haystack
    assert bytes.fromhex(secret).decode("latin-1") not in haystack
    assert [r.getMessage() for r in caplog.records] == ["audit_key_generated"]  # first use only


def test_generation_is_atomic_two_first_uses_end_with_one_key(
    key_file: Path, data_dir: Path
) -> None:
    ids: list[str] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(8)

    def work() -> None:
        try:
            barrier.wait()
            ids.append(provision_key(key_file, data_dir=data_dir).key_id)
        except BaseException as exc:  # noqa: BLE001 - collected and asserted empty below
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(set(ids)) == 1
    assert [p.name for p in key_file.parent.iterdir()] == ["audit.key"]


def test_reading_never_creates_a_key_and_a_missing_one_fails_loudly(
    key_file: Path, data_dir: Path
) -> None:
    with pytest.raises(AuditKeyMissing) as excinfo:
        read_key_file(key_file, data_dir=data_dir)
    assert excinfo.value.reason_code == "audit_key_absent"
    assert not key_file.exists() and not key_file.parent.exists()


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"\n", "key_file_malformed"),
        (b"abc\n", "key_file_malformed"),
        (b"A" * 64 + b"\n", "key_file_malformed"),  # upper case is not what martes writes
        (b"g" * 64 + b"\n", "key_file_malformed"),
        (b"0" * 63 + b"\n", "key_file_malformed"),
        (b"0" * 65 + b"\n", "key_file_malformed"),
        (b"0" * 64 + b"\nextra\n", "key_file_malformed"),
        (b"x" * 4096, "key_file_malformed"),
    ],
)
def test_an_existing_malformed_key_file_is_refused_and_never_overwritten(
    key_file: Path, data_dir: Path, content: bytes, reason: str
) -> None:
    assert content != b""  # an empty file means "generate": see the bind-mount tests below
    key_file.parent.mkdir()
    key_file.write_bytes(content)
    os.chmod(key_file, 0o600)
    for call in (provision_key, read_key_file):
        with pytest.raises(AuditKeyUnreadable) as excinfo:
            call(key_file, data_dir=data_dir)
        assert excinfo.value.reason_code == reason
        assert str(excinfo.value) == "the audit key file cannot be used"  # fixed text, no path
    assert key_file.read_bytes() == content  # replacing a key would orphan the chain it signed


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660, 0o666, 0o700 | 0o077])
def test_a_key_file_readable_by_anyone_else_is_refused(
    key_file: Path, data_dir: Path, mode: int
) -> None:
    key_file.parent.mkdir()
    key_file.write_text("a" * 64 + "\n", encoding="ascii")
    os.chmod(key_file, mode)
    for call in (provision_key, read_key_file):
        with pytest.raises(AuditKeyUnreadable) as excinfo:
            call(key_file, data_dir=data_dir)
        assert excinfo.value.reason_code == "key_file_mode_unsafe"
    assert mode_of(key_file) == mode  # refused as found: nothing is "repaired" silently


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_owner_only_modes_are_accepted(key_file: Path, data_dir: Path, mode: int) -> None:
    key_file.parent.mkdir()
    key_file.write_text("ab" * 32 + "\n", encoding="ascii")
    os.chmod(key_file, mode)
    assert (
        read_key_file(key_file, data_dir=data_dir).key_id
        == AuditKey(bytes.fromhex("ab" * 32)).key_id
    )


def test_a_symlink_or_a_directory_is_not_a_key_file(
    key_file: Path, data_dir: Path, tmp_path: Path
) -> None:
    real = tmp_path / "elsewhere.key"
    real.write_text("ab" * 32 + "\n", encoding="ascii")
    os.chmod(real, 0o600)
    key_file.parent.mkdir()
    key_file.symlink_to(real)
    with pytest.raises(AuditKeyUnreadable) as excinfo:
        read_key_file(key_file, data_dir=data_dir)
    assert excinfo.value.reason_code == "key_file_unreadable"
    key_file.unlink()
    key_file.mkdir(mode=0o700)
    with pytest.raises(AuditKeyUnreadable) as excinfo:
        read_key_file(key_file, data_dir=data_dir)
    assert excinfo.value.reason_code == "key_file_not_regular"


def test_a_key_file_inside_the_data_directory_is_refused_before_anything_is_written(
    data_dir: Path, tmp_path: Path
) -> None:
    inside = data_dir / "audit.key"
    nested = data_dir / "deeper" / "audit.key"
    through_link = tmp_path / "link"
    through_link.symlink_to(data_dir)
    for path in (inside, nested, through_link / "audit.key", data_dir):
        for call in (provision_key, read_key_file):
            with pytest.raises(AuditKeyUnreadable) as excinfo:
                call(path, data_dir=data_dir)
            assert excinfo.value.reason_code == "key_file_in_data_dir"
    assert list(data_dir.iterdir()) == []


def test_a_relative_key_path_is_refused(data_dir: Path) -> None:
    with pytest.raises(AuditKeyUnreadable) as excinfo:
        provision_key(Path("audit.key"), data_dir=data_dir)
    assert excinfo.value.reason_code == "key_file_not_absolute"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_an_unwritable_location_fails_closed_with_a_fixed_reason_code(
    tmp_path: Path, data_dir: Path
) -> None:
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)  # like a read-only secrets mount
    try:
        with pytest.raises(AuditKeyUnreadable) as excinfo:
            provision_key(locked / "audit.key", data_dir=data_dir)
        assert excinfo.value.reason_code == "key_file_unwritable"
        assert list(locked.iterdir()) == []
    finally:
        locked.chmod(0o700)


# --- the container profile: an empty single-file bind mount is filled in place -------------------


def empty_mount(key_file: Path, mode: int = 0o600) -> int:
    key_file.parent.mkdir(exist_ok=True)
    key_file.write_bytes(b"")
    os.chmod(key_file, mode)
    return key_file.stat().st_ino


def test_an_empty_owner_only_file_is_filled_in_place_with_a_key(
    key_file: Path, data_dir: Path
) -> None:
    inode = empty_mount(key_file)
    key = provision_key(key_file, data_dir=data_dir)
    assert key_file.stat().st_ino == inode  # the same file: no rename, no replacement
    assert mode_of(key_file) == 0o600
    assert re.fullmatch(r"[0-9a-f]{64}\n", key_file.read_text(encoding="ascii"))
    assert key.key_id == read_key_file(key_file, data_dir=data_dir).key_id
    assert [p.name for p in key_file.parent.iterdir()] == ["audit.key"]  # no sibling file made
    assert provision_key(key_file, data_dir=data_dir).key_id == key.key_id  # and never refilled


def test_in_place_generation_needs_no_write_access_to_the_directory(
    tmp_path: Path, data_dir: Path
) -> None:
    mount = tmp_path / "secrets"
    mount.mkdir()
    key_file = mount / "martes_audit_key"
    empty_mount(key_file)
    mount.chmod(0o500)  # a read-only secrets directory: only the file itself is writable
    try:
        assert provision_key(key_file, data_dir=data_dir).key_id
        assert [p.name for p in mount.iterdir()] == ["martes_audit_key"]
    finally:
        mount.chmod(0o700)


def test_reading_never_fills_an_empty_file(key_file: Path, data_dir: Path) -> None:
    empty_mount(key_file)
    with pytest.raises(AuditKeyUnreadable) as excinfo:
        read_key_file(key_file, data_dir=data_dir)
    assert excinfo.value.reason_code == "key_file_empty"
    assert key_file.read_bytes() == b""


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o666])
def test_an_empty_file_open_to_others_is_refused_not_filled(
    key_file: Path, data_dir: Path, mode: int
) -> None:
    empty_mount(key_file, mode)
    with pytest.raises(AuditKeyUnreadable) as excinfo:
        provision_key(key_file, data_dir=data_dir)
    assert excinfo.value.reason_code == "key_file_mode_unsafe"
    assert key_file.read_bytes() == b""
    assert mode_of(key_file) == mode


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_an_empty_read_only_file_fails_closed_as_unwritable(key_file: Path, data_dir: Path) -> None:
    empty_mount(key_file, 0o400)
    with pytest.raises(AuditKeyUnreadable) as excinfo:
        provision_key(key_file, data_dir=data_dir)
    assert excinfo.value.reason_code == "key_file_unwritable"
    assert key_file.read_bytes() == b""


def test_two_first_uses_of_an_empty_file_end_with_one_key(key_file: Path, data_dir: Path) -> None:
    empty_mount(key_file)
    ids: list[str] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(8)

    def work() -> None:
        try:
            barrier.wait()
            ids.append(provision_key(key_file, data_dir=data_dir).key_id)
        except BaseException as exc:  # noqa: BLE001 - collected and asserted empty below
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(set(ids)) == 1
    assert read_key_file(key_file, data_dir=data_dir).key_id == ids[0]


def test_the_in_place_key_never_reaches_a_captured_stream(
    key_file: Path,
    data_dir: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    empty_mount(key_file)
    with caplog.at_level(logging.DEBUG):
        provision_key(key_file, data_dir=data_dir)
    out, err = capsys.readouterr()
    assert secret_text(key_file) not in out + err + caplog.text
    assert [r.getMessage() for r in caplog.records] == ["audit_key_generated"]
