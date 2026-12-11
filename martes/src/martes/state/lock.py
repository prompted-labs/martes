"""The data-directory lock (design § "Engine": one engine process per invocation owns all state).

An exclusive ``flock`` on ``engine.lock``. The kernel releases it when the holder exits or
crashes, so a dead engine never leaves a stale lock. ``wait_seconds`` is the ``--queue`` wait:
0 (the default) fails at once with ``EngineBusy``; ``None`` waits without bound.
"""

from __future__ import annotations

import fcntl
import os
import stat
import time
from types import TracebackType
from typing import Final, Self

from martes.obs import counter, get_logger
from martes.state.datadir import FILE_MODE, DataDirectory
from martes.state.errors import DataDirectoryUnsafe, EngineBusy

__all__ = ["EngineLock", "acquire_engine_lock"]

_POLL_SECONDS: Final = 0.05
_log = get_logger("martes.state")


class EngineLock:
    """A held data-directory lock. Release it explicitly or use it as a context manager."""

    def __init__(self, fd: int, waited_ms: int) -> None:
        self._fd: int | None = fd
        self._waited_ms = waited_ms

    @property
    def held(self) -> bool:
        return self._fd is not None

    @property
    def waited_ms(self) -> int:
        """How long acquiring took, in whole milliseconds (the lock-wait alert input)."""
        return self._waited_ms

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.release()


def _open_lock_file(directory: DataDirectory) -> int:
    try:
        fd = os.open(
            directory.lock_path,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            FILE_MODE,
        )
    except OSError:
        raise DataDirectoryUnsafe("data_file_unsafe") from None
    st = os.fstat(fd)
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.geteuid()
        or stat.S_IMODE(st.st_mode) & 0o077
    ):
        os.close(fd)
        raise DataDirectoryUnsafe("data_file_unsafe")
    return fd


def acquire_engine_lock(
    directory: DataDirectory, *, wait_seconds: float | None = 0.0
) -> EngineLock:
    """Take the exclusive engine lock, waiting up to ``wait_seconds`` (None: without bound).

    Raises ``EngineBusy`` if the lock is still held when the wait ends.
    """
    if wait_seconds is not None and wait_seconds < 0:
        raise ValueError("wait_seconds must not be negative")
    fd = _open_lock_file(directory)
    started = time.monotonic()
    deadline = None if wait_seconds is None else started + wait_seconds
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                os.close(fd)
                error = EngineBusy()
                counter("engine_busy_count").add()
                counter("engine_lock_wait_ms").add(int((now - started) * 1000))
                _log.exception_event("engine_busy", error, reason_code=error.reason_code)
                raise error from None
            time.sleep(_POLL_SECONDS if deadline is None else min(_POLL_SECONDS, deadline - now))
        except BaseException:
            os.close(fd)
            raise
        else:
            break
    waited_ms = int((time.monotonic() - started) * 1000)
    counter("engine_lock_wait_ms").add(waited_ms)
    _log.info("engine_lock_acquired", duration_ms=waited_ms)
    return EngineLock(fd, waited_ms)
