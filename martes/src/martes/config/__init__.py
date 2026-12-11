"""C-01 ``config``: the only module that reads configuration sources (design T-3 C-01; plan S-04).

* ``load_config`` -- the engine-start sequence: credentials, environment refusal, layer merge
  and validation, the protected set, the endpoint and role-class checks (``martes.config.loader``);
* ``KEYS`` -- the keys M0 and M1 read and the layers that may set them (``martes.config.keys``);
* ``PROTECTED`` -- the package-coded protected set (``martes.config.protected``);
* ``Credentials`` -- environment-only credentials, registered for redaction
  (``martes.config.credentials``);
* ``ConfigLocked``, ``ConfigInvalid`` -- the named configuration errors, exit 6
  (``martes.config.errors``).
"""

from martes.config.credentials import CREDENTIAL_SET, Credentials, key_strength_problem
from martes.config.environment import DaemonEndpoint, check_endpoint, is_refused_variable
from martes.config.errors import ConfigError, ConfigInvalid, ConfigLocked, EnvironmentRefused
from martes.config.keys import KEYS, LOCAL_ROLES, REMOTE_ROLES, ROLES, KeySpec
from martes.config.loader import (
    ConfigSources,
    Entry,
    LoadedConfig,
    Snapshot,
    StartupFacts,
    load_config,
)
from martes.config.protected import PROTECTED, ProtectedMember, is_protected_name

__all__ = [
    "CREDENTIAL_SET",
    "KEYS",
    "LOCAL_ROLES",
    "PROTECTED",
    "REMOTE_ROLES",
    "ROLES",
    "ConfigError",
    "ConfigInvalid",
    "ConfigLocked",
    "ConfigSources",
    "Credentials",
    "DaemonEndpoint",
    "Entry",
    "EnvironmentRefused",
    "KeySpec",
    "LoadedConfig",
    "ProtectedMember",
    "Snapshot",
    "StartupFacts",
    "check_endpoint",
    "is_protected_name",
    "is_refused_variable",
    "key_strength_problem",
    "load_config",
]
