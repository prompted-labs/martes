"""The audit key (design T-5 "Audit key"; plan A4, A10, MF-8, NQ-7).

**Source.** The key lives in one place: the file named by the ``audit.key_file`` configuration key
(a protected, site-locked key whose default sits outside the chain's data directory). There is no
environment variable and no command-line form: the user never handles a key. ``provision_key``
generates it on first use with a CSPRNG (256 bits, written as 64 lowercase hex characters) into a
file of mode 0600, and ``read_key_file`` loads an existing one without ever creating it (the
reader behind ``audit verify``: a missing key fails loudly).

**Never shown.** The key is never stored in a row, printed, logged or committed. Every audit row
records only the **key id**, a short value derived from the key by a one-way function that
identifies which key was in use without revealing it. Failures carry a fixed reason code and
never a path, a size or a byte of the file.

**Container profile.** The key file is a single-file bind mount that the operator creates empty
with owner-only mode (S-51; plan NQ-11). Nothing can be renamed or linked into a mount point, so
an existing **empty** file means "generate": the key is written into that same file, in place,
under an exclusive lock so two first uses cannot interleave. ``read_key_file`` never fills one.

**Fail closed.** An existing key file that is unreadable, malformed, not a regular file, or
readable by anyone but its owner is refused; it is never overwritten (replacing a key would
orphan the chain it signed). A key file inside the data directory is refused: the key must not
travel with the chain it protects.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Final, NoReturn

from martes.audit.errors import AuditKeyInvalid, AuditKeyMissing, AuditKeyUnreadable
from martes.obs import get_logger

__all__ = [
    "KEY_BYTES",
    "KEY_FILE_MODE",
    "KEY_ID_LENGTH",
    "AuditKey",
    "provision_key",
    "read_key_file",
]

KEY_ID_LENGTH: Final = 16
KEY_BYTES: Final = 32
KEY_FILE_MODE: Final = 0o600
_KEY_ID_LABEL: Final = b"martes.audit.key-id/1"
_INPUT_LABEL: Final = b"martes.audit.keyed-input/1\x00"
_LINK_LABEL: Final = b"martes.audit.chain-link/2\x00"
_KEY_FILE_TEXT: Final = re.compile(rb"[0-9a-f]{64}\n?")
_MAX_FILE_BYTES: Final = 128
_PARENT_MODE: Final = 0o700
_log = get_logger("martes.audit")


class AuditKey:
    """An audit key held in memory only. ``repr`` and ``str`` show the key id, never the key."""

    __slots__ = ("_key_id", "_secret")

    def __init__(self, secret: str | bytes) -> None:
        if isinstance(secret, str):
            material = secret.encode("utf-8")
        elif isinstance(secret, bytes):
            material = secret
        else:
            raise AuditKeyInvalid
        if not material:
            raise AuditKeyInvalid
        self._secret = material
        self._key_id = hmac.new(material, _KEY_ID_LABEL, hashlib.sha256).hexdigest()[:KEY_ID_LENGTH]

    @property
    def key_id(self) -> str:
        """16 lowercase hex characters identifying this key (derived; reveals nothing usable)."""
        return self._key_id

    def keyed_hash(self, data: bytes) -> str:
        """HMAC-SHA-256 of ``data`` under this key, as 64 lowercase hex characters.

        The refusal rows' hash of a request. It is an equality oracle for anyone who holds the
        key and a candidate text; it is not a confidentiality control.
        """
        return hmac.new(self._secret, _INPUT_LABEL + data, hashlib.sha256).hexdigest()

    def link(self, prev_hash: str, body: bytes) -> str:
        """The chain link: HMAC-SHA-256 over the previous link and a row's canonical body."""
        message = _LINK_LABEL + prev_hash.encode("ascii") + b"\x00" + body
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def __repr__(self) -> str:
        return f"AuditKey(key_id={self._key_id!r})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("an AuditKey is never serialised")

    def __copy__(self) -> NoReturn:
        raise TypeError("an AuditKey is never copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("an AuditKey is never copied")


def _outside_data_dir(key_file: Path, data_dir: Path) -> None:
    """Refuse a relative key path and one that resolves inside the data directory."""
    if not key_file.is_absolute():
        raise AuditKeyUnreadable("key_file_not_absolute")
    try:
        resolved = key_file.parent.resolve() / key_file.name
        root = data_dir.resolve()
    except (OSError, RuntimeError):
        raise AuditKeyUnreadable("key_file_unreadable") from None
    if resolved == root or root in resolved.parents:
        raise AuditKeyUnreadable("key_file_in_data_dir")


def _load(key_file: Path) -> AuditKey:
    """Read an existing key file (never creating it); ``AuditKeyMissing`` when it is absent."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(key_file, flags)
    except FileNotFoundError:
        raise AuditKeyMissing from None
    except OSError:
        raise AuditKeyUnreadable("key_file_unreadable") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AuditKeyUnreadable("key_file_not_regular")
        if info.st_mode & 0o077:
            raise AuditKeyUnreadable("key_file_mode_unsafe")
        if info.st_size == 0:
            raise AuditKeyUnreadable("key_file_empty")
        if info.st_size > _MAX_FILE_BYTES:
            raise AuditKeyUnreadable("key_file_malformed")
        data = os.read(fd, _MAX_FILE_BYTES + 1)
    except OSError:
        raise AuditKeyUnreadable("key_file_unreadable") from None
    finally:
        os.close(fd)
    if _KEY_FILE_TEXT.fullmatch(data) is None:
        raise AuditKeyUnreadable("key_file_malformed")
    return AuditKey(bytes.fromhex(data.decode("ascii").strip()))


def _fill_empty(key_file: Path) -> AuditKey | None:
    """Write a fresh key into an existing empty key file, in place (the bind-mount case).

    Returns the key written, or ``None`` when another first use filled the file while this one
    waited for the lock (the caller then loads it). The file keeps its inode; its mode must
    already be owner-only, and is set to 0600 when the filesystem allows.
    """
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(key_file, flags)
    except OSError:
        raise AuditKeyUnreadable("key_file_unwritable") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AuditKeyUnreadable("key_file_not_regular")
        if info.st_mode & 0o077:
            raise AuditKeyUnreadable("key_file_mode_unsafe")
        if info.st_size != 0:
            return None
        try:
            os.fchmod(fd, KEY_FILE_MODE)
        except OSError:
            pass  # a mount may refuse chmod; the owner-only check above already held
        text = secrets.token_bytes(KEY_BYTES).hex().encode("ascii") + b"\n"
        os.write(fd, text)
        os.fsync(fd)
    except OSError:
        raise AuditKeyUnreadable("key_file_unwritable") from None
    finally:
        os.close(fd)  # closing releases the lock
    _log.info("audit_key_generated")
    return AuditKey(bytes.fromhex(text.decode("ascii").strip()))


def read_key_file(key_file: Path, *, data_dir: Path) -> AuditKey:
    """Load the audit key from ``key_file`` and never create it.

    Raises ``AuditKeyMissing`` (``audit_key_absent``) when the file does not exist and
    ``AuditKeyUnreadable`` (a fixed ``key_file_*`` reason code) for every other failure,
    including a key file inside ``data_dir``.
    """
    _outside_data_dir(key_file, data_dir)
    return _load(key_file)


def provision_key(key_file: Path, *, data_dir: Path) -> AuditKey:
    """Load the audit key, generating it on first use.

    When ``key_file`` does not exist, a 256-bit key from the operating system's CSPRNG is written
    to it with mode 0600 (its directory is created 0700 when missing). An existing empty file is
    filled in place (``_fill_empty``: the container bind-mount case). The write is atomic: the
    key goes to a private temporary file in the same directory, then is hard-linked to its name,
    so no reader ever sees a partial key and two first uses race to one key. An existing file is
    loaded and never replaced. Raises ``AuditKeyUnreadable`` for every failure.
    """
    _outside_data_dir(key_file, data_dir)
    try:
        return _load(key_file)
    except AuditKeyMissing:
        pass
    except AuditKeyUnreadable as error:
        if error.reason_code != "key_file_empty":
            raise
        filled = _fill_empty(key_file)
        return filled if filled is not None else _load(key_file)
    parent = key_file.parent
    tmp = parent / f".{key_file.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    text = secrets.token_bytes(KEY_BYTES).hex().encode("ascii") + b"\n"
    created = False
    try:
        os.makedirs(parent, mode=_PARENT_MODE, exist_ok=True)
        fd = os.open(tmp, flags, KEY_FILE_MODE)
        try:
            os.fchmod(fd, KEY_FILE_MODE)
            os.write(fd, text)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, key_file)
            created = True
        except FileExistsError:
            pass
    except OSError:
        raise AuditKeyUnreadable("key_file_unwritable") from None
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    if created:
        _log.info("audit_key_generated")
        return AuditKey(bytes.fromhex(text.decode("ascii").strip()))
    try:  # another first use won the race: take its key
        return _load(key_file)
    except AuditKeyMissing:
        raise AuditKeyUnreadable("key_file_unwritable") from None
