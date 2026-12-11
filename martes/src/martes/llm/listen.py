"""The bare-host listen check (SEC-R4-05 (a); design T-4 check 11, engine side).

On the bare-host profile the engine refuses to start if the daemon's port is listening on any
address other than loopback. Inside a container the engine cannot see the host's sockets, so
this check runs on the bare-host profile only; the container profile relies on the host-side
listen check (A15, PT-11 (b)).

The listing comes from the operating system's socket table, read with the system's own
read-only listing tools at fixed absolute paths (never a ``PATH`` lookup), with fixed argument
lists and a minimal environment:

* macOS: ``/usr/sbin/netstat -an -p tcp`` **and** ``/usr/sbin/lsof -nP -iTCP:<port>
  -sTCP:LISTEN -Fn``. Both run and their listeners are combined: netstat can see every user's
  sockets but some hosts restrict what it lists; lsof always sees this user's own processes,
  which is where a per-user daemon runs;
* Linux: ``ss -Hltn`` from a fixed set of system paths.

No daemon file is opened and no connection is made. The parsers are pure functions.
``listen_addresses`` returns every address listening on the port; ``non_loopback`` keeps the
ones that are not in 127.0.0.0/8 or ``::1`` -- the wildcard forms (``*``, ``0.0.0.0``, ``::``)
included. A host where no listing tool ran is ``None``: the caller decides what that means.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from typing import Final, Literal

__all__ = [
    "LISTING_TIMEOUT_SECONDS",
    "ListenReport",
    "ListingFormat",
    "listen_addresses",
    "listing_commands",
    "non_loopback",
    "read_listen_addresses",
]

ListingFormat = Literal["netstat", "lsof", "ss"]

LISTING_TIMEOUT_SECONDS: Final = 10.0
MAX_LISTING_BYTES: Final = 8 * 1024 * 1024
_DARWIN_NETSTAT: Final = "/usr/sbin/netstat"
_DARWIN_LSOF: Final = "/usr/sbin/lsof"
_LINUX_SS: Final = ("/usr/bin/ss", "/bin/ss", "/usr/sbin/ss", "/sbin/ss")
_ENVIRONMENT: Final = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
_DARWIN_ROW: Final = re.compile(r"^tcp(?:4|6|46)\s+\d+\s+\d+\s+(\S+)\s+\S+\s+LISTEN\b")
_LINUX_ROW: Final = re.compile(r"^LISTEN\s+\d+\s+\d+\s+(\S+)\s+\S+")
_LSOF_ROW: Final = re.compile(r"^n(\S+)$")
# lsof exits 1 when it finds no matching socket; that is an empty listing, not a failure.
_OK_EXIT: Final[dict[ListingFormat, frozenset[int]]] = {
    "netstat": frozenset({0}),
    "lsof": frozenset({0, 1}),
    "ss": frozenset({0}),
}
# Wildcard forms as listings print them (matched in a listing; nothing binds here).
_WILDCARDS: Final = frozenset({"*", "0.0.0.0", "::", "[::]", "*.*"})  # noqa: S104


@dataclass(frozen=True)
class ListenReport:
    """The addresses found listening on ``port``, and those that are not loopback."""

    port: int
    addresses: tuple[str, ...]
    non_loopback: tuple[str, ...]

    @property
    def loopback_only(self) -> bool:
        return bool(self.addresses) and not self.non_loopback


def _darwin_split(local: str) -> tuple[str, str] | None:
    host, sep, port = local.rpartition(".")
    return (host, port) if sep and host else None


def _colon_split(local: str) -> tuple[str, str] | None:
    host, sep, port = local.rpartition(":")
    if not sep or not host:
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, port


def listen_addresses(listing: str, *, form: ListingFormat, port: int) -> tuple[str, ...]:
    """Every local address listening on ``port`` in a listing (pure; see the module docstring)."""
    row = {"netstat": _DARWIN_ROW, "lsof": _LSOF_ROW, "ss": _LINUX_ROW}[form]
    split = _darwin_split if form == "netstat" else _colon_split
    found: list[str] = []
    for line in listing.splitlines():
        match = row.match(line.strip())
        if match is None:
            continue
        parts = split(match.group(1))
        if parts is None or parts[1] != str(port):
            continue
        address = parts[0].split("%", 1)[0]
        if address not in found:
            found.append(address)
    return tuple(found)


def _is_loopback(address: str) -> bool:
    if address in _WILDCARDS:
        return False
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv6Address):
        return parsed == ipaddress.IPv6Address("::1")
    return parsed in ipaddress.IPv4Network("127.0.0.0/8")


def non_loopback(addresses: tuple[str, ...]) -> tuple[str, ...]:
    """The addresses that are not loopback (anything unparseable counts as not loopback)."""
    return tuple(a for a in addresses if not _is_loopback(a))


def listing_commands(port: int) -> tuple[tuple[ListingFormat, tuple[str, ...]], ...]:
    """This host's listing tools and their arguments (empty if none is available)."""
    found: list[tuple[ListingFormat, tuple[str, ...]]] = []
    if sys.platform == "darwin":
        if os.access(_DARWIN_NETSTAT, os.X_OK):
            found.append(("netstat", (_DARWIN_NETSTAT, "-an", "-p", "tcp")))
        if os.access(_DARWIN_LSOF, os.X_OK):
            found.append(("lsof", (_DARWIN_LSOF, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fn")))
    elif sys.platform.startswith("linux"):
        for path in _LINUX_SS:
            if os.access(path, os.X_OK):
                found.append(("ss", (path, "-Hltn")))
                break
    return tuple(found)


async def _run_listing(form: ListingFormat, argv: tuple[str, ...]) -> str | None:
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=dict(_ENVIRONMENT),
        )
    except OSError:
        return None
    try:
        output, _ = await asyncio.wait_for(process.communicate(), LISTING_TIMEOUT_SECONDS)
    except TimeoutError:
        process.kill()
        await process.wait()
        return None
    if process.returncode not in _OK_EXIT[form] or len(output) > MAX_LISTING_BYTES:
        return None
    return output.decode("ascii", "replace")


async def read_listen_addresses(port: int) -> ListenReport | None:
    """Run the listing tools and report the listeners on ``port``; ``None`` if none ran."""
    addresses: list[str] = []
    ran = False
    for form, argv in listing_commands(port):
        listing = await _run_listing(form, argv)
        if listing is None:
            continue
        ran = True
        for address in listen_addresses(listing, form=form, port=port):
            if address not in addresses:
                addresses.append(address)
    if not ran:
        return None
    found = tuple(addresses)
    return ListenReport(port=port, addresses=found, non_loopback=non_loopback(found))
