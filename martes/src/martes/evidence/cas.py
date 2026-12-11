"""The content-addressed store (design C-07, T-5; plan S-43).

Objects are kept by the SHA-256 of their bytes under ``<data dir>/cas/<first two hex>/<hex>``:
directories mode 0700, files mode 0600, written through a private temporary file and renamed into
place, never overwritten. The store is for PDFs, renders, crops, canonical markdown and
**untainted** LLM texts (design C-07).

**The store refuses request-derived content** (DoD 3: "CAS refuses ``RequestDerived`` content"):

* a ``RequestDerived`` value, or anything declaring ``payload_class == "request_derived"`` or
  ``persist_text == "never"`` (a ``FetchBody``, a ``FetchPlan``, a pass), is refused by name before
  its type is looked at;
* the caller must state ``tainted`` explicitly (no default, so an undeclared call fails): ``True``
  is refused, because bytes carry no taint of their own and the caller is the only party that
  knows;
* only exactly ``bytes`` is accepted.

CAS is outside the redaction scope (T-8), which is why this refusal exists at the door.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Final, Literal

from martes.evidence.errors import CasCorrupt, CasRefused
from martes.evidence.taint import is_tainted
from martes.obs import counter
from martes.state.datadir import DATA_DIR_MODE, FILE_MODE, DataDirectory

__all__ = ["CAS_DIR_NAME", "CAS_KINDS", "CasKind", "ContentStore"]

CAS_DIR_NAME: Final = "cas"
CAS_KINDS: Final = (
    "pdf",
    "render",
    "crop",
    "markdown",
    "llm_text",
    "parse",
    "visuals",
    "jsonld",
    "shacl",
    "paper_vocabulary",
)
CasKind = Literal[
    "pdf",
    "render",
    "crop",
    "markdown",
    "llm_text",
    "parse",
    "visuals",
    "jsonld",
    "shacl",
    "paper_vocabulary",
]

_DIGEST: Final = re.compile(r"[0-9a-f]{64}")


def _check_digest(digest: object) -> str:
    if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
        raise CasRefused("digest_invalid")
    return digest


def _private_directory(path: Path) -> None:
    """Create ``path`` mode 0700 if absent; refuse a link, a non-directory or a loose mode."""
    try:
        os.mkdir(path, DATA_DIR_MODE)
        os.chmod(path, DATA_DIR_MODE)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISDIR(st.st_mode)
        or st.st_uid != os.geteuid()
        or stat.S_IMODE(st.st_mode) & 0o077
    ):
        raise CasCorrupt


class ContentStore:
    """The content store of one data directory."""

    def __init__(self, directory: DataDirectory) -> None:
        self._root = directory.root / CAS_DIR_NAME

    @property
    def root(self) -> Path:
        return self._root

    def _object_path(self, digest: str) -> Path:
        return self._root / digest[:2] / digest

    def put(self, content: object, *, kind: str, tainted: bool) -> str:
        """Store ``content`` (bytes) and return its SHA-256 hex digest.

        Raises ``CasRefused`` for request-derived or tainted content, a non-``bytes`` value or an
        unknown ``kind``; nothing is written then.
        """
        if is_tainted(content):
            counter("cas_put_refused_count").add(reason_code="request_derived")
            raise CasRefused("request_derived")
        if tainted is not False:
            counter("cas_put_refused_count").add(reason_code="tainted")
            raise CasRefused("tainted")
        if kind not in CAS_KINDS:
            raise CasRefused("kind_unknown")
        if type(content) is not bytes:
            raise CasRefused("not_bytes")
        digest = hashlib.sha256(content).hexdigest()
        _private_directory(self._root)
        shard = self._root / digest[:2]
        _private_directory(shard)
        target = shard / digest
        if target.exists() or target.is_symlink():
            self._verify(target, digest)
        else:
            self._write_new(shard, target, content)
        counter("cas_put_count").add(kind=kind)
        return digest

    def get(self, digest: str) -> bytes:
        """The bytes stored under ``digest``, verified against it."""
        name = _check_digest(digest)
        path = self._object_path(name)
        try:
            data = self._read(path)
        except FileNotFoundError:
            raise KeyError("no such object") from None
        if hashlib.sha256(data).hexdigest() != name:
            raise CasCorrupt
        return data

    def has(self, digest: str) -> bool:
        name = _check_digest(digest)
        return self._object_path(name).is_file()

    @staticmethod
    def _read(path: Path) -> bytes:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            raise
        except OSError:
            raise CasCorrupt from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
                raise CasCorrupt
            with os.fdopen(fd, "rb", closefd=False) as handle:
                return handle.read()
        finally:
            os.close(fd)

    def _verify(self, target: Path, digest: str) -> None:
        try:
            data = self._read(target)
        except FileNotFoundError:
            raise CasCorrupt from None
        if hashlib.sha256(data).hexdigest() != digest:
            raise CasCorrupt

    @staticmethod
    def _write_new(shard: Path, target: Path, content: bytes) -> None:
        temporary = shard / f".tmp-{secrets.token_hex(8)}"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, FILE_MODE)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.link(temporary, target)  # fails if a concurrent writer got there first
        except FileExistsError:
            pass
        finally:
            temporary.unlink(missing_ok=True)
