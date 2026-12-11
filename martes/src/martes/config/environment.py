"""Environment rules of C-01: the refusal list, the ``LOGFIRE_API_KEY`` clearing and the endpoint.

Design T-3 C-01, T-5 "Credentials and endpoint", T-4 "The single-daemon floor" check 1 and the
static half of check 2:

* **Refused at startup** (exit 6, ``ConfigLocked("env.<name>")``, the value never read):
  ``OLLAMA_*``, ``OPENAI_*``, ``MARTES_OLLAMA_KEY``, ``MARTES_OLLAMA_CLOUD_URL``,
  ``MARTES_OLLAMA_LOCAL_URL``, and every ``LOGFIRE_*`` except ``LOGFIRE_TOKEN`` and
  ``LOGFIRE_API_KEY``. The ``LOGFIRE_*`` rule is the C-23 telemetry policy's
  ``environment.refused_at_startup`` row, referenced by key. ``OTEL_*`` is refused too: the
  telemetry SDK reads it and C-23 refuses it at configure (a conservative reading,
  recorded in the run record).
* **Cleared before telemetry configuration, never read:** ``LOGFIRE_API_KEY``.
* **The endpoint** ``MARTES_OLLAMA_URL`` is required and not secret. Its static shape is checked
  here (``http``; a literal loopback host or ``localhost`` on the bare host;
  ``host.docker.internal`` in the container profile). Resolving and pinning the address is the
  daemon client's half of the check (C-06), because only C-04 may resolve names (K-03).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, MutableMapping
from dataclasses import dataclass
from typing import Final, Literal
from urllib.parse import urlsplit

from martes.config.errors import ConfigInvalid, ConfigLocked, EnvironmentRefused
from martes.obs.schema import is_refused_environment_variable

__all__ = [
    "CLEARED_VARIABLE",
    "ENDPOINT_VARIABLE",
    "REFUSED_NAMES",
    "REFUSED_PREFIXES",
    "DaemonEndpoint",
    "EndpointForm",
    "Profile",
    "check_endpoint",
    "clear_before_telemetry",
    "is_refused_variable",
    "refuse_environment",
]

Profile = Literal["bare_host", "container"]
EndpointForm = Literal["loopback", "localhost", "host_gateway"]

REFUSED_PREFIXES: Final = ("OLLAMA_", "OPENAI_", "OTEL_")
REFUSED_NAMES: Final = frozenset(
    {"MARTES_OLLAMA_KEY", "MARTES_OLLAMA_CLOUD_URL", "MARTES_OLLAMA_LOCAL_URL"}
)
CLEARED_VARIABLE: Final = "LOGFIRE_API_KEY"
ENDPOINT_VARIABLE: Final = "MARTES_OLLAMA_URL"

_CONTAINER_HOST: Final = "host.docker.internal"
_LOCALHOST: Final = "localhost"
_ENDPOINT_KEY: Final = "daemon.endpoint"


def is_refused_variable(name: str) -> bool:
    """True if ``name`` is on the refusal list (compared upper-cased: fail closed)."""
    upper = name.upper()
    if upper.startswith(REFUSED_PREFIXES) or upper in REFUSED_NAMES:
        return True
    return is_refused_environment_variable(upper)


def refuse_environment(names: Iterable[str]) -> None:
    """Raise ``EnvironmentRefused`` naming every refused variable present. Values are not read."""
    refused = tuple(name for name in names if is_refused_variable(name))
    if refused:
        raise EnvironmentRefused(refused)


def clear_before_telemetry(environ: MutableMapping[str, str]) -> bool:
    """Remove ``LOGFIRE_API_KEY`` without reading it. True if it was present."""
    if CLEARED_VARIABLE in environ:
        del environ[CLEARED_VARIABLE]
        return True
    return False


@dataclass(frozen=True)
class DaemonEndpoint:
    """The daemon endpoint after the static check. Not part of the configuration snapshot."""

    base_url: str
    host: str
    port: int | None
    form: EndpointForm


def _locked(reason_code: str) -> ConfigLocked:
    return ConfigLocked(_ENDPOINT_KEY, layer="environment", reason_code=reason_code)


def _host_form(host: str, profile: Profile) -> EndpointForm:
    if profile == "container":
        if host == _CONTAINER_HOST:
            return "host_gateway"
        raise _locked("endpoint_host")
    if host == _LOCALHOST:
        return "localhost"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise _locked("endpoint_host") from None
    if address.is_loopback and not (
        isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None
    ):
        return "loopback"
    raise _locked("endpoint_host")


def check_endpoint(value: str | None, profile: Profile) -> DaemonEndpoint:
    """Check ``MARTES_OLLAMA_URL``'s static shape for the deployment profile.

    Absent or empty: ``ConfigInvalid("env.MARTES_OLLAMA_URL")``. Any other failure:
    ``ConfigLocked("daemon.endpoint")`` (T-4 floor check 2), including ``https://ollama.com/v1``,
    a public name, a public or LAN address, credentials in the URL, a path, query or fragment.
    """
    if value is None or not value.strip():
        raise ConfigInvalid(
            f"env.{ENDPOINT_VARIABLE}", layer="environment", reason_code="endpoint_absent"
        )
    text = value.strip()
    if any(ch.isspace() or ord(ch) < 0x20 for ch in text):
        raise _locked("endpoint_shape")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise _locked("endpoint_shape") from None
    if parts.scheme != "http":
        raise _locked("endpoint_scheme")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise _locked("endpoint_userinfo")
    if parts.query or parts.fragment or text.endswith(("?", "#")):
        raise _locked("endpoint_query")
    if parts.path not in ("", "/"):
        raise _locked("endpoint_path")
    host = parts.hostname
    if not host:
        raise _locked("endpoint_host")
    form = _host_form(host, profile)
    shown = f"[{host}]" if ":" in host else host
    base_url = f"http://{shown}" + (f":{port}" if port is not None else "")
    return DaemonEndpoint(base_url=base_url, host=host, port=port, form=form)
