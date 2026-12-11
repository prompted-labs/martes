"""Named configuration errors (design T-4 "Named errors": ``ConfigLocked``, ``ConfigInvalid``).

Both are configuration errors, exit 6 at the CLI (T-4 "Exit codes"). Every error carries a fixed
snake_case ``reason_code`` and a message that names a configuration key, a layer or an
environment variable, and never a value: C-23 reduces an exception to its type and
``reason_code`` (T-8 "Exceptions"), and the fixed message keeps every other reader equally safe.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from martes.config.loader import StartupFacts

__all__ = [
    "LAYER_NAMES",
    "ConfigError",
    "ConfigInvalid",
    "ConfigLocked",
    "EnvironmentRefused",
    "safe_key",
]

# The configuration layers in merge order, plus the process environment (credentials, the
# endpoint and the refusal list are environment-only, T-5).
LAYER_NAMES: Final = ("package", "site", "scientist", "per_query", "environment")

_SNAKE: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_KEY: Final = re.compile(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)*")
_ENV_KEY: Final = re.compile(r"env\.[A-Za-z_][A-Za-z0-9_]{0,127}")
_UNSHOWN_KEY: Final = "unnamed_key"


def safe_key(key: object) -> str:
    """``key`` if it has a configuration-key or ``env.<NAME>`` shape, else a fixed stand-in.

    A key read from a layer file is attacker-shaped input; only a well-formed name is echoed.
    """
    if (
        isinstance(key, str)
        and len(key) <= 128
        and (_KEY.fullmatch(key) or _ENV_KEY.fullmatch(key))
    ):
        return key
    return _UNSHOWN_KEY


class ConfigError(Exception):
    """Base of the configuration errors: exit 6, a fixed reason code, a value-free message."""

    exit_code: Final[int] = 6
    reason_code: str = "config_error"

    def __init__(self, key: str, *, layer: str, reason_code: str, message: str) -> None:
        if layer not in LAYER_NAMES:
            raise ValueError("unknown configuration layer")
        if not _SNAKE.fullmatch(reason_code):
            raise ValueError("a reason code is snake_case")
        self.key = safe_key(key)
        self.layer = layer
        self.reason_code = reason_code
        # Set by ``load_config`` on a refusal: what the start knew (credentials, deployment), so
        # the CLI can write the protected-key-violation audit row. Never part of the message.
        self.startup: StartupFacts | None = None
        super().__init__(f"{message}: {self.key} (layer {layer}, reason {reason_code})")


class ConfigLocked(ConfigError):
    """A layer tried to set or remove a key it may not change (``ConfigLocked(key)``, exit 6).

    Raised for a protected-set member set by any layer that may not set it, a site-locked key
    set by the scientist or per-query layer, a key outside a layer's rights, and the startup
    rules the protected set carries (environment refusal, endpoint rule, role-class name form).
    """

    def __init__(self, key: str, *, layer: str, reason_code: str) -> None:
        super().__init__(key, layer=layer, reason_code=reason_code, message="configuration locked")


class ConfigInvalid(ConfigError):
    """A configuration source or value is invalid (``ConfigInvalid(path)``, exit 6; fails closed).

    ``key`` is the configuration path: a dotted key, a layer name, ``env.<NAME>``, or
    ``egress.policy.<file>`` for a package policy file.
    """

    def __init__(self, key: str, *, layer: str, reason_code: str) -> None:
        super().__init__(key, layer=layer, reason_code=reason_code, message="configuration invalid")


class EnvironmentRefused(ConfigLocked):
    """One or more refused variables are present (``ConfigLocked("env.<name>")``, exit 6).

    ``key`` names the first refused variable in sorted order; ``names`` lists every refused
    variable present. Only names are kept: the values are never read.
    """

    def __init__(self, names: tuple[str, ...]) -> None:
        if not names:
            raise ValueError("an environment refusal names at least one variable")
        self.names = tuple(sorted(names))
        super().__init__(f"env.{self.names[0]}", layer="environment", reason_code="env_refused")
