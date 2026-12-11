"""The daemon bind check (A9; SEC-R4-05; design T-4 check 11, engine side; plan S-47).

**Bare host.** The engine reads the operating system's observed listeners for the configured
daemon endpoint's port (``martes.llm.listen``: system listing tools at fixed paths, no connection,
no daemon file) and classifies each one with the one rule table the host-side script
``deploy/host/check-listener.sh`` uses (``deploy/host/tests/fixtures/address_cases.tsv``):

* a listener named exactly ``127.0.0.1:<port>`` or ``[::1]:<port>`` is ``loopback``;
* a name that is not ``<host>:<port>`` for this port is ``unparseable``;
* every other name is ``non_loopback``: the wildcards, any other 127.x address, the long form of
  ``::1``, an IPv4-mapped form, a host name and every routable address.

This is stricter than the daemon client's own startup rule (the whole of 127.0.0.0/8), on purpose:
the two tools must agree on one table. A non-loopback or unparseable listener is
``non_loopback_refused``; no listener at all (or no listing tool that ran) is ``no_listener``.
Either is a configuration error (exit 6) and **no remote-role call is made**: the orchestrator
checks before it opens the daemon client, so nothing is sent to the configured port.

**Container profile.** The engine cannot see the host's sockets, so it records
``not_observed_by_engine``. That value is attestation-grade, operator-run and point-in-time: the
host-side check (``check-listener.sh``, PT-11) is what looked, and the engine makes no claim.

The result is a closed value. No address, port or process name goes on a line, a span or the
error; the run row keeps the result only (``martes.state.set_daemon_bind_check``).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Final, Literal

from martes.config import ConfigInvalid
from martes.llm.listen import ListenReport, read_listen_addresses

__all__ = [
    "BIND_KEY",
    "LOOPBACK_HOSTS",
    "BindResult",
    "ListenObserver",
    "bind_error",
    "check_daemon_bind",
    "classify_listener",
    "listener_name",
]

BIND_KEY: Final = "daemon.endpoint"
LOOPBACK_HOSTS: Final = frozenset({"127.0.0.1", "[::1]"})

BindResult = Literal[
    "loopback_only", "non_loopback_refused", "no_listener", "not_observed_by_engine"
]
ListenObserver = Callable[[int], Awaitable[ListenReport | None]]
Listener = Literal["loopback", "non_loopback", "unparseable"]


def listener_name(address: str, port: int) -> str:
    """A listener as the shared table names it: ``a.b.c.d:<port>`` or ``[v6]:<port>``."""
    host = f"[{address}]" if ":" in address else address
    return f"{host}:{port}"


def classify_listener(name: str, port: int) -> Listener:
    """The shared rule table, applied to one listener name (see the module docstring)."""
    suffix = f":{port}"
    if not name.endswith(suffix) or len(name) == len(suffix):
        return "unparseable"
    return "loopback" if name[: -len(suffix)] in LOOPBACK_HOSTS else "non_loopback"


def bind_error(result: BindResult) -> ConfigInvalid | None:
    """The configuration error a refusing result raises, or ``None`` for one that passes."""
    if result == "non_loopback_refused":
        return ConfigInvalid(
            BIND_KEY, layer="environment", reason_code="daemon_listen_not_loopback"
        )
    if result == "no_listener":
        return ConfigInvalid(BIND_KEY, layer="environment", reason_code="daemon_listen_unverified")
    return None


async def check_daemon_bind(
    profile: str, port: int, observe: ListenObserver = read_listen_addresses
) -> BindResult:
    """The bind-check result for ``profile`` (``bare_host`` or ``container``) and ``port``."""
    if profile == "container":
        return "not_observed_by_engine"
    report = await observe(port)
    if report is None or not report.addresses:
        return "no_listener"
    classes = {classify_listener(listener_name(a, port), port) for a in report.addresses}
    return "loopback_only" if classes == {"loopback"} else "non_loopback_refused"
