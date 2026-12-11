"""The canary-only environment, the N3-6 runner credential rule and the ephemeral keys.

Plan S-12b; ``G2_security_consult.md`` § 1 (N3-6) and C3, C5; plan A10; G1 card DoD 1.

**Canary values.** PT-0's fixture gives every credential a canary value (design PT-0: "canary
values for every credential (T-5) plus ``LOGFIRE_API_KEY``"). ``CanaryEnvironment.generate``
makes one per name in ``CANARY_CREDENTIALS``: the prefix ``CANARY-`` and 40 random lowercase
characters, all distinct, each passing C-01's length-and-placeholder rule. They exist in memory
only; ``repr`` shows names, never values.

**Ephemeral keys (A10; C3).** The Qdrant key and the audit key of a proving session are the
canary values of ``MARTES_QDRANT_KEY`` and ``MARTES_AUDIT_KEY``: generated in memory here, and
recorded only as key ids (``key_ids``). Every key the runner generates carries the ``CANARY-``
prefix, so any session's environment also satisfies the N3-6 rule below.

The audit canary is the key of the runner process's own chains (``ProvingSession.audit_writer``;
read them with ``audit_key()``). ``MARTES_AUDIT_KEY`` is retired as an engine input (S-41, NQ-7):
an engine container takes its key only from its ``audit.key_file``, which martes generates into
the session's temporary key file (``ProvingSession.audit_key_file``), so the canary reaches a
container as an ignored, redacted stray and never as the key.

**The runner credential rule (N3-6).** ``require_canary_environment`` refuses if any credential
variable present in an environment has a value that does not start with ``CANARY-`` (an empty
value fails too), or if ``MARTES_SECRETS_FILE`` is set at all (C5: PT-0 runs with it unset, so
the real secrets file is never loaded). The refusal names the variable, never its value.

The credential variables checked are the G1 credential set (C-01's ``CREDENTIAL_SET``), plus
``LOGFIRE_API_KEY`` (the SDK fallback C-23 clears), plus C-23's exact-value registry variables,
plus the credential variables the M0 stack's libraries read on their own
(``THIRD_PARTY_CREDENTIALS``). A broad suffix rule (every ``*_KEY``) is deliberately not used:
base images set public, non-secret variables such as ``GPG_KEY``.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import string
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final, NoReturn

from martes.audit import AuditKey, provision_key, read_key_file
from martes.config.credentials import AUDIT_KEY, CREDENTIAL_SET, QDRANT_KEY, key_strength_problem
from martes.fixtures.loader import package_fixture_manifest
from martes.obs.schema import load_decision
from proving.runner.errors import RunnerRefused

__all__ = [
    "CANARY_CREDENTIALS",
    "CANARY_PREFIX",
    "CREDENTIAL_VARIABLES",
    "LOGFIRE_API_KEY",
    "REQUEST_TEXT_CANARY_ID",
    "SECRETS_FILE_VARIABLE",
    "THIRD_PARTY_CREDENTIALS",
    "CanaryEnvironment",
    "credential_values",
    "persisted_admin_key",
    "qdrant_key_id",
    "request_text_canary",
    "require_canary_environment",
]

CANARY_PREFIX: Final = "CANARY-"
LOGFIRE_API_KEY: Final = "LOGFIRE_API_KEY"
SECRETS_FILE_VARIABLE: Final = "MARTES_SECRETS_FILE"
REQUEST_TEXT_CANARY_ID: Final = "canary.request_text"

# Credential variables that libraries in the M0 images read without martes asking: the OpenAI
# SDK (OPENAI_API_KEY), Ollama clients (OLLAMA_API_KEY), Materials Project clients (MP_API_KEY,
# PMG_MAPI_KEY), the Qdrant client and server (QDRANT_API_KEY, QDRANT__SERVICE__API_KEY).
THIRD_PARTY_CREDENTIALS: Final = frozenset(
    {
        "OPENAI_API_KEY",
        "OLLAMA_API_KEY",
        "MP_API_KEY",
        "PMG_MAPI_KEY",
        "QDRANT_API_KEY",
        "QDRANT__SERVICE__API_KEY",
    }
)

CANARY_CREDENTIALS: Final[tuple[str, ...]] = (*CREDENTIAL_SET, LOGFIRE_API_KEY)
"""Every name PT-0 gives a canary value: the G1 credential set plus ``LOGFIRE_API_KEY``."""


def _registry_variables() -> frozenset[str]:
    rules = load_decision("redaction")
    return frozenset(str(v) for v in rules["values"]["exact_values"]["variables"])


CREDENTIAL_VARIABLES: Final[frozenset[str]] = frozenset(
    {*CANARY_CREDENTIALS, *_registry_variables(), *THIRD_PARTY_CREDENTIALS}
)

_ALPHABET: Final = string.ascii_lowercase + string.digits
_RANDOM_LENGTH: Final = 40
_QDRANT_KEY_ID_LABEL: Final = b"martes.proving.qdrant-key-id/1\x00"
_CANARY_TOKEN: Final = re.compile(r"CANARY-[0-9a-z]{20,}", re.ASCII)


def credential_values(environ: Mapping[str, str]) -> dict[str, str]:
    """The credential variables present in ``environ``, by name (in memory only)."""
    return {name: environ[name] for name in sorted(CREDENTIAL_VARIABLES) if name in environ}


def require_canary_environment(environ: Mapping[str, str]) -> None:
    """N3-6 and C5: refuse unless every credential value present is a ``CANARY-`` value and
    ``MARTES_SECRETS_FILE`` is unset. Names the first offending variable, never its value."""
    if SECRETS_FILE_VARIABLE in environ:
        raise RunnerRefused("secrets_file_set", SECRETS_FILE_VARIABLE)
    for name, value in credential_values(environ).items():
        if not value.startswith(CANARY_PREFIX) or len(value) <= len(CANARY_PREFIX):
            raise RunnerRefused("credential_not_canary", name)


def qdrant_key_id(value: str) -> str:
    """16 hex characters identifying a Qdrant key without revealing it."""
    digest = hashlib.sha256(_QDRANT_KEY_ID_LABEL + value.encode("utf-8")).hexdigest()
    return digest[:16]


def request_text_canary() -> str:
    """The one ``CANARY-`` token inside the ``canary.request_text`` fixture (verified bytes)."""
    text = package_fixture_manifest().load(REQUEST_TEXT_CANARY_ID).text()
    tokens: set[str] = set(_CANARY_TOKEN.findall(text))
    if len(tokens) != 1:
        raise RunnerRefused("request_text_canary_not_unique", REQUEST_TEXT_CANARY_ID)
    return next(iter(tokens))


_ADMIN_KEY_NAME: Final = "audit.key"
_ADMIN_DATA_NAME: Final = "data"


def persisted_admin_key(state_root: Path) -> AuditKey:
    """The admin state's audit key, persisted at ``<state_root>/audit.key`` (S-70-h1).

    The S-70 admin state outlives one run, so its chain's key must too: a key regenerated per
    session cannot verify an earlier session's rows (F-1, FU-M1-114). The key is provisioned and
    read through the product's own functions, so every refusal is the product's -- absolute path,
    0600 file in a 0700 directory, regular file, ``O_NOFOLLOW``, size, and not-inside-the-data-
    directory -- and none is re-implemented here. The S-70 drill is the only caller; S-18 and the
    tag selftests keep the session's ephemeral canary key. The key never enters an environment
    variable.
    """
    key_file = state_root / _ADMIN_KEY_NAME
    data_dir = state_root / _ADMIN_DATA_NAME
    provision_key(key_file, data_dir=data_dir)
    return read_key_file(key_file, data_dir=data_dir)


def _new_value(taken: set[str]) -> str:
    while True:
        value = CANARY_PREFIX + "".join(secrets.choice(_ALPHABET) for _ in range(_RANDOM_LENGTH))
        if value not in taken and key_strength_problem(value) is None:
            return value


class CanaryEnvironment:
    """One canary value per ``CANARY_CREDENTIALS`` name, generated in memory."""

    __slots__ = ("_values",)

    def __init__(self, values: Mapping[str, str]) -> None:
        if set(values) != set(CANARY_CREDENTIALS):
            raise RunnerRefused("canary_set_incomplete")
        if len(set(values.values())) != len(values):
            raise RunnerRefused("canary_values_not_distinct")
        for name, value in values.items():
            if not value.startswith(CANARY_PREFIX) or key_strength_problem(value) is not None:
                raise RunnerRefused("canary_value_invalid", name)
        self._values: Mapping[str, str] = MappingProxyType(dict(values))

    @classmethod
    def generate(cls) -> CanaryEnvironment:
        taken: set[str] = set()
        values: dict[str, str] = {}
        for name in CANARY_CREDENTIALS:
            values[name] = _new_value(taken)
            taken.add(values[name])
        return cls(values)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._values)

    def value(self, name: str) -> str:
        return self._values[name]

    def items(self) -> Iterator[tuple[str, str]]:
        return iter(self._values.items())

    def as_environment(self) -> dict[str, str]:
        """A fresh mapping of every canary credential, for a child process environment."""
        return dict(self._values)

    def key_ids(self) -> dict[str, str]:
        """The key ids of the two ephemeral keys: what a run record may hold (A10; C3)."""
        return {
            AUDIT_KEY: AuditKey(self._values[AUDIT_KEY]).key_id,
            QDRANT_KEY: qdrant_key_id(self._values[QDRANT_KEY]),
        }

    def audit_key(self) -> AuditKey:
        """The session's ephemeral audit key, as the audit chain takes it."""
        return AuditKey(self._values[AUDIT_KEY])

    def __repr__(self) -> str:
        return f"CanaryEnvironment(names={sorted(self._values)!r})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("a canary environment is never serialised")

    def __copy__(self) -> NoReturn:
        raise TypeError("a canary environment is never copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("a canary environment is never copied")
