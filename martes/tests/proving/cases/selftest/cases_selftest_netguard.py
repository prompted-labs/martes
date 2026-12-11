"""A pytest plugin for the S-13 conformance runs of ``tests/live``: no network, docker or ollama.

Loaded with ``-p cases_selftest_netguard`` in a child pytest. From configure time on, every socket
``connect`` to a non-loopback address or to port 11434, every name lookup, and every subprocess
whose program is ``docker`` or ``ollama`` raises. A live case that tried to make its call without
authorisation would fail loudly here instead of reaching anything.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import subprocess
from typing import Any

import pytest

_BLOCKED_PROGRAMS = frozenset({"docker", "ollama"})


def _loopback(host: object) -> bool:
    try:
        return ipaddress.ip_address(str(host).split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def pytest_configure(config: pytest.Config) -> None:
    real_connect = socket.socket.connect
    real_popen_init = subprocess.Popen.__init__

    def connect(self: socket.socket, address: Any) -> None:
        host, port = (address[0], address[1]) if isinstance(address, tuple) else (address, 0)
        if port == 11434 or not _loopback(host):
            raise OSError("S-13 conformance run: network refused")
        real_connect(self, address)

    def lookup(*args: Any, **kwargs: Any) -> Any:
        raise OSError("S-13 conformance run: name lookup refused")

    def popen_init(self: subprocess.Popen[Any], args: Any, *rest: Any, **kwargs: Any) -> None:
        argv = [args] if isinstance(args, (str, bytes)) else list(args)
        program = os.path.basename(str(argv[0])) if argv else ""
        if program in _BLOCKED_PROGRAMS:
            raise OSError("S-13 conformance run: docker and ollama are refused")
        real_popen_init(self, args, *rest, **kwargs)

    socket.socket.connect = connect  # type: ignore[method-assign,assignment]
    socket.getaddrinfo = lookup
    subprocess.Popen.__init__ = popen_init  # type: ignore[method-assign]
