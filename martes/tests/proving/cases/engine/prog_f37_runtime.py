"""F-37 runtime half: what the engine container itself shows (engine; plan S-13; C5).

Inspection from the inside, never ``docker inspect`` and never ``compose config`` (both print
interpolated environment values). Reads only the container's own ``/proc`` and ``/sys`` and makes
one TCP *connect* to ``qdrant:6333`` (no HTTP request is sent). Reports one ``f37_runtime``
``martes.result/1`` line with presence facts and counts: the user id, whether the root file system
is read-only (mount options and an actual write attempt), the effective capability set and
``no_new_privs``, the number of mounts whose source or target names the daemon's home, whether the
names ``ollama`` and ``ollama-daemon`` resolve, whether ``qdrant`` resolves and accepts a
connection, whether its address lies on the interface that carries the default route (it must
not: ``internal`` has no gateway), the number of listening sockets, and the cgroup memory and pids
limits. Mount destinations are listed; mount sources never are.
"""

from __future__ import annotations

import contextlib
import fcntl
import io
import ipaddress
import os
import socket
import struct
import sys

from martes.obs import emit_result, get_logger, install_logging

SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B
QDRANT_HOST = "qdrant"
QDRANT_PORT = 6333
OLLAMA_NAMES = ("ollama", "ollama-daemon")


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return ""


def _mounts() -> list[tuple[str, str, str, str]]:
    """(root, mount point, options, source) per mountinfo line."""
    rows: list[tuple[str, str, str, str]] = []
    for line in _read("/proc/self/mountinfo").splitlines():
        left, _, right = line.partition(" - ")
        parts = left.split()
        tail = right.split()
        if len(parts) >= 6 and len(tail) >= 2:
            rows.append((parts[3], parts[4], parts[5], tail[1]))
    return rows


def _root_read_only(mounts: list[tuple[str, str, str, str]]) -> bool:
    options_ro = any(
        point == "/" and "ro" in options.split(",") for _r, point, options, _s in mounts
    )
    try:
        with open("/f37-root-write-probe", "w", encoding="utf-8"):
            writable = True
    except OSError:
        writable = False
    return options_ro and not writable


def _status(name: str) -> str:
    for line in _read("/proc/self/status").splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip()
    return ""


def _resolves(name: str, port: int) -> str | None:
    try:
        infos = socket.getaddrinfo(name, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return None
    return str(infos[0][4][0]) if infos else None


def _connects(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=5.0):
            return True
    except OSError:
        return False


def _interface_networks() -> dict[str, ipaddress.IPv4Network]:
    found: dict[str, ipaddress.IPv4Network] = {}
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        try:
            names = os.listdir("/sys/class/net")
        except OSError:
            names = []
        for name in names:
            if name == "lo":
                continue
            packed = struct.pack("256s", name.encode()[:15])
            try:
                addr = fcntl.ioctl(probe.fileno(), SIOCGIFADDR, packed)[20:24]
                mask = fcntl.ioctl(probe.fileno(), SIOCGIFNETMASK, packed)[20:24]
            except OSError:
                continue
            network = ipaddress.IPv4Network(
                (socket.inet_ntoa(addr), socket.inet_ntoa(mask)), strict=False
            )
            found[name] = network
    finally:
        probe.close()
    return found


def _default_route_interfaces() -> set[str]:
    names: set[str] = set()
    for line in _read("/proc/net/route").splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 4 and cols[1] == "00000000" and int(cols[3], 16) & 0x2:
            names.add(cols[0])
    return names


def _hex_address(text: str) -> str:
    """``/proc/net/tcp`` ``local_address`` (``0100007F:0035``) as ``address:port``."""
    host, _, port = text.partition(":")
    raw = bytes.fromhex(host)
    if len(raw) == 4:
        address = str(ipaddress.IPv4Address(raw[::-1]))
    else:
        words = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
        address = f"[{ipaddress.IPv6Address(words)}]"
    return f"{address}:{int(port, 16)}"


def _listening_sockets() -> list[str]:
    """T5: every TCP socket in LISTEN in the engine's network namespace, as ``address:port``
    (no payload; Docker's embedded DNS resolver listens on ``127.0.0.11`` here)."""
    found: list[str] = []
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in _read(table).splitlines()[1:]:
            cols = line.split()
            if len(cols) > 3 and cols[3] == "0A":
                try:
                    found.append(_hex_address(cols[1]))
                except ValueError:
                    found.append("unparsed")
    return sorted(found)


def _loopback(entry: str) -> bool:
    host = entry.rsplit(":", 1)[0].strip("[]")
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _limited(path: str) -> bool:
    text = _read(path).split()
    return bool(text) and text[0] != "max"


def main() -> None:
    install_logging(deployment="container")
    mounts = _mounts()
    home_mounts = sum(
        1
        for root, point, _o, source in mounts
        if any(".ollama" in part or "/ollama" in part.lower() for part in (root, point, source))
    )
    destinations = sorted(
        {
            point
            for _r, point, _o, _s in mounts
            if point.startswith(("/etc/martes", "/var/lib", "/tmp", "/home", "/opt"))  # noqa: S108
        }
    )
    listening = _listening_sockets()
    qdrant = _resolves(QDRANT_HOST, QDRANT_PORT)
    networks = _interface_networks()
    default_names = _default_route_interfaces()
    on_default = False
    if qdrant is not None:
        target = ipaddress.IPv4Address(qdrant)
        on_default = any(name in default_names and target in net for name, net in networks.items())
    emit_result(
        "f37_runtime",
        {
            "uid": os.getuid(),
            "gid": os.getgid(),
            "root_read_only": _root_read_only(mounts),
            "cap_eff": _status("CapEff"),
            "no_new_privs": _status("NoNewPrivs") == "1",
            "mount_count": len(mounts),
            "daemon_home_mounts": home_mounts,
            "mount_destinations": ",".join(destinations)[:400],
            "ollama_name_resolves": any(_resolves(n, 11434) is not None for n in OLLAMA_NAMES),
            "qdrant_resolves": qdrant is not None,
            "qdrant_address": qdrant,
            "qdrant_reachable": qdrant is not None and _connects(qdrant, QDRANT_PORT),
            "qdrant_on_default_route": on_default,
            "interfaces": len(networks),
            "default_route_interfaces": len(default_names),
            "listening_sockets": len(listening),
            "listening_addresses": ",".join(listening)[:400],
            "listening_non_loopback": sum(1 for a in listening if not _loopback(a)),
            "memory_limited": _limited("/sys/fs/cgroup/memory.max"),
            "pids_limited": _limited("/sys/fs/cgroup/pids.max"),
        },
    )


PREFLIGHT_COMMANDS: tuple[str, ...] = ("f37_runtime",)
"""Every result command this program can write (an offline test checks the list against the
source)."""
PREFLIGHT_LOGGERS: tuple[str, ...] = ()
"""Every logger component this program builds (an offline test checks it against the source)."""


def preflight() -> int:
    """``--preflight`` (PT-0 live attempt, D1/D2): the module's imports have already run; build
    the logging and every logger this program uses, and write each result command it can write
    once, through the real ``emit_result`` (``martes.result/1`` validation), into a discarded
    buffer. Then one ``preflight`` result line on stdout (``program``, ``ok: true``) and exit
    0. No network call, no environment read, no data directory."""
    install_logging(deployment="container")
    for component in PREFLIGHT_LOGGERS:
        get_logger(component)
    with contextlib.redirect_stdout(io.StringIO()):
        for command in PREFLIGHT_COMMANDS:
            emit_result(command, {"preflight": True})
    emit_result(
        "preflight",
        {
            "program": "prog_f37_runtime",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    main()
