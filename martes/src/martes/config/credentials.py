"""Credentials: read from the environment only, registered for exact-value redaction (C-01).

Design T-5 "Credentials and endpoint" and T-3 C-01; plan S-04 (SEC-R4-08; CP-D0 C3):

* the credential set is ``MARTES_MP_KEY``, ``MARTES_OPENALEX_KEY``, ``MARTES_SEARCH_KEY``,
  ``MARTES_QDRANT_KEY``, ``MARTES_AUDIT_KEY``, ``MARTES_CONTACT_ADDRESS`` and ``LOGFIRE_TOKEN``;
* every member present is registered in C-23's exact-value registry before anything else
  happens, so a value is redacted even when startup then refuses it;
* credentials never enter the configuration snapshot; ``config show`` reports presence only,
  with no prefix, suffix or hash (CP-D0 C5);
* the Qdrant key is refused whenever it is set or the Qdrant client asks for it, when absent,
  empty, short (under 32 characters) or a placeholder;
* ``MARTES_AUDIT_KEY`` is **retired** (plan S-41; the NQ-7 ruling "the user never handles a key").
  The audit key now comes only from the file named by ``audit.key_file``, which martes generates
  on first use (``martes.audit.key``). The name stays in the set so that a stray value is still
  registered for exact-value redaction and reported by presence only; it is never read as a key,
  never checked, and never required.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final, NoReturn

from martes.config.errors import ConfigInvalid
from martes.obs.redaction import SecretRegistry

__all__ = [
    "AUDIT_KEY",
    "CREDENTIAL_SET",
    "MIN_KEY_LENGTH",
    "QDRANT_KEY",
    "Credentials",
    "check_start_keys",
    "key_strength_problem",
    "read_credentials",
]

AUDIT_KEY: Final = "MARTES_AUDIT_KEY"  # retired: redacted and presence-reported, never read
QDRANT_KEY: Final = "MARTES_QDRANT_KEY"
CREDENTIAL_SET: Final = (
    "MARTES_MP_KEY",
    "MARTES_OPENALEX_KEY",
    "MARTES_SEARCH_KEY",
    QDRANT_KEY,
    AUDIT_KEY,
    "MARTES_CONTACT_ADDRESS",
    "LOGFIRE_TOKEN",
)
MIN_KEY_LENGTH: Final = 32

# The package placeholder list. A stripped, lower-cased value is a placeholder if it contains
# any of these fragments, or consists of one repeated character. The site example's sentinel
# ``placeholder-not-a-real-key`` (T-8) is covered by the first fragment. PT-0's canary values
# (``CANARY-`` and at least 32 random characters) match none of them.
_PLACEHOLDER_FRAGMENTS: Final = (
    "placeholder",
    "changeme",
    "change-me",
    "change_me",
    "replaceme",
    "replace-me",
    "replace_me",
    "your-",
    "your_",
    "yourkey",
    "not-a-real",
    "not_a_real",
    "notareal",
    "example",
    "dummy",
    "sample",
    "<",
    ">",
    "${",
    "xxxxxxxx",
)


def key_strength_problem(value: str | None) -> str | None:
    """The reason code a key fails the length-and-placeholder rule with, or ``None`` if it passes.

    The rule is the Qdrant key's, and the proving runner's canary-key check (plan S-04).
    """
    if value is None:
        return "credential_absent"
    stripped = value.strip()
    if not stripped:
        return "credential_empty"
    lowered = stripped.lower()
    if len(set(lowered)) == 1 or any(fragment in lowered for fragment in _PLACEHOLDER_FRAGMENTS):
        return "credential_placeholder"
    if len(stripped) < MIN_KEY_LENGTH:
        return "credential_short"
    return None


def _require_strong(name: str, value: str | None) -> str:
    problem = key_strength_problem(value)
    if problem is not None or value is None:
        raise ConfigInvalid(
            f"env.{name}", layer="environment", reason_code=problem or "credential_absent"
        )
    return value


class Credentials:
    """The credential values, held in memory only. ``repr`` shows presence, never a value."""

    __slots__ = ("_values",)

    def __init__(self, values: Mapping[str, str]) -> None:
        unknown = set(values) - set(CREDENTIAL_SET)
        if unknown:
            raise ValueError("only credential-set members are held")
        self._values: dict[str, str] = dict(values)

    def is_set(self, name: str) -> bool:
        """True if ``name`` was in the environment at all (even empty)."""
        if name not in CREDENTIAL_SET:
            raise KeyError(name)
        return name in self._values

    def present(self, name: str) -> bool:
        """True if ``name`` is set to a non-blank value."""
        if name not in CREDENTIAL_SET:
            raise KeyError(name)
        value = self._values.get(name)
        return value is not None and bool(value.strip())

    def presence(self) -> dict[str, bool]:
        """Presence of every credential-set member, by name (what ``config show`` reports)."""
        return {name: self.present(name) for name in CREDENTIAL_SET}

    def get(self, name: str) -> str | None:
        """The value of ``name`` for its one consumer, or ``None`` when it is not present.

        The retired audit-key name has no consumer: it always gives ``None``.
        """
        if name == AUDIT_KEY or not self.present(name):
            return None
        return self._values[name]

    def qdrant_key(self) -> str:
        """``MARTES_QDRANT_KEY`` for the Qdrant client; refused unless it passes the rule."""
        return _require_strong(QDRANT_KEY, self._values.get(QDRANT_KEY))

    def __repr__(self) -> str:
        shown = ", ".join(
            f"{name}={'present' if ok else 'absent'}" for name, ok in self.presence().items()
        )
        return f"Credentials({shown})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("credentials are never serialised")

    def __copy__(self) -> NoReturn:
        raise TypeError("credentials are never copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("credentials are never copied")


def read_credentials(environ: Mapping[str, str], registry: SecretRegistry) -> Credentials:
    """Read the credential set from ``environ`` and register every value present.

    Registration comes before every check, so a value that startup then refuses is still
    redacted. ``check_start_keys`` applies the key rule afterwards.
    """
    if frozenset(CREDENTIAL_SET) != registry.variables:
        raise ConfigInvalid(
            "credentials", layer="environment", reason_code="credential_set_mismatch"
        )
    values = {name: environ[name] for name in CREDENTIAL_SET if name in environ}
    for name, value in values.items():
        registry.register(name, value)
    return Credentials(values)


def check_start_keys(credentials: Credentials) -> None:
    """The engine-start key rule: the Qdrant key whenever it is set. The audit key is not a
    credential: it is read from ``audit.key_file`` where the audit chain is opened."""
    if credentials.is_set(QDRANT_KEY):
        credentials.qdrant_key()
