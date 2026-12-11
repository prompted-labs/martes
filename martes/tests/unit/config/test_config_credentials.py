"""C-01 credentials: environment-only, registered for redaction, presence only (S-04).

SEC-R4-08 / CP-D0 C3: an empty, short (under 32 characters) or placeholder ``MARTES_QDRANT_KEY``
refuses the engine start when it is set. PT-0's canary form (``CANARY-`` and 32+ random
characters) passes the rule.

S-41 (NQ-7) retired ``MARTES_AUDIT_KEY``: the audit key now comes only from ``audit.key_file``,
so no value of that variable, and no absence of it, refuses a start or is ever read as a key.
"""

from __future__ import annotations

import copy
import pickle
import secrets
from pathlib import Path

import pytest
from config_support import (
    SYNTHETIC_AUDIT_KEY,
    SYNTHETIC_MP_KEY,
    SYNTHETIC_QDRANT_KEY,
    base_environ,
    sources,
)

from martes.config import CREDENTIAL_SET, ConfigInvalid, Credentials, load_config
from martes.config.credentials import MIN_KEY_LENGTH, key_strength_problem
from martes.obs import secret_registry

WEAK_KEYS = [
    ("", "credential_empty"),
    ("    ", "credential_empty"),
    ("short-but-random-9f2c", "credential_short"),
    ("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d", "credential_short"),  # 31 characters
    ("placeholder-not-a-real-key", "credential_placeholder"),
    ("placeholder-not-a-real-key-0123456789abcdef", "credential_placeholder"),
    ("changeme-0123456789abcdef0123456789abcdef", "credential_placeholder"),
    ("<your audit key here, 32 characters or more>", "credential_placeholder"),
    ("${MARTES_AUDIT_KEY_FROM_THE_SECRET_STORE_PLEASE}", "credential_placeholder"),
    ("example-key-0123456789abcdef0123456789abcdef", "credential_placeholder"),
    ("x" * 48, "credential_placeholder"),
]


def _canary() -> str:
    return "CANARY-" + secrets.token_hex(16)


def test_the_credential_set_is_the_redaction_registry_set() -> None:
    assert frozenset(CREDENTIAL_SET) == secret_registry().variables


@pytest.mark.parametrize("value", [value for value, _ in WEAK_KEYS] + [SYNTHETIC_AUDIT_KEY])
def test_the_retired_audit_variable_never_refuses_or_feeds_a_start(
    tmp_path: Path, value: str
) -> None:
    config = load_config(sources(tmp_path, environ=base_environ(MARTES_AUDIT_KEY=value)))
    assert config.credentials.get("MARTES_AUDIT_KEY") is None  # never handed to a consumer
    assert not hasattr(config.credentials, "audit_key")
    assert "MARTES_AUDIT_KEY" in secret_registry().variables  # still redacted when it is set
    if value.strip():
        assert secret_registry().redact(value) != value


def test_an_absent_audit_variable_does_not_refuse_a_start(tmp_path: Path) -> None:
    env = base_environ()
    del env["MARTES_AUDIT_KEY"]
    config = load_config(sources(tmp_path, environ=env))
    assert config.credentials.presence()["MARTES_AUDIT_KEY"] is False
    assert config.snapshot.entries["audit.key_file"].layer == "package"  # the key's one source


def test_canary_form_and_synthetic_keys_pass_the_rule() -> None:
    canary = _canary()
    assert len(canary) >= MIN_KEY_LENGTH
    assert key_strength_problem(canary) is None
    assert key_strength_problem(SYNTHETIC_AUDIT_KEY) is None
    assert key_strength_problem(secrets.token_urlsafe(32)) is None


@pytest.mark.parametrize(("value", "reason"), WEAK_KEYS)
def test_weak_qdrant_key_refuses_startup_when_set(tmp_path: Path, value: str, reason: str) -> None:
    env = base_environ(MARTES_QDRANT_KEY=value)
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, environ=env))
    assert caught.value.key == "env.MARTES_QDRANT_KEY"
    assert caught.value.reason_code == reason


def test_absent_qdrant_key_refuses_the_qdrant_client(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path))
    with pytest.raises(ConfigInvalid) as caught:
        config.credentials.qdrant_key()
    assert caught.value.key == "env.MARTES_QDRANT_KEY"
    assert caught.value.reason_code == "credential_absent"
    good = load_config(sources(tmp_path / "b", environ=base_environ(MARTES_QDRANT_KEY=_canary())))
    assert good.credentials.qdrant_key().startswith("CANARY-")


def test_every_credential_present_is_registered_even_when_startup_refuses(tmp_path: Path) -> None:
    canaries = {name: _canary() for name in CREDENTIAL_SET}
    canaries["MARTES_QDRANT_KEY"] = "short-but-random-9f2c"
    env = {"MARTES_OLLAMA_URL": "http://127.0.0.1:11434", **canaries}
    with pytest.raises(ConfigInvalid):
        load_config(sources(tmp_path, environ=env))
    registry = secret_registry()
    assert registry.registered_variables() == frozenset(CREDENTIAL_SET)
    for value in canaries.values():
        assert registry.contains_value(f"prefix {value} suffix")
        assert registry.redact(value) != value


def test_presence_only_and_no_credential_in_the_snapshot(tmp_path: Path) -> None:
    env = base_environ(MARTES_MP_KEY=SYNTHETIC_MP_KEY, MARTES_QDRANT_KEY=SYNTHETIC_QDRANT_KEY)
    config = load_config(sources(tmp_path, environ=env))
    presence = config.credentials.presence()
    assert presence == {
        "MARTES_MP_KEY": True,
        "MARTES_OPENALEX_KEY": False,
        "MARTES_SEARCH_KEY": False,
        "MARTES_QDRANT_KEY": True,
        "MARTES_AUDIT_KEY": True,
        "MARTES_CONTACT_ADDRESS": False,
        "LOGFIRE_TOKEN": False,
    }
    rendered = repr(config.credentials) + repr(config.snapshot)
    for value in (SYNTHETIC_AUDIT_KEY, SYNTHETIC_MP_KEY, SYNTHETIC_QDRANT_KEY):
        assert value not in rendered
        assert all(value not in str(e.value) for e in config.snapshot.entries.values())
    assert config.credentials.get("MARTES_MP_KEY") == SYNTHETIC_MP_KEY
    assert config.credentials.get("MARTES_OPENALEX_KEY") is None


def test_credentials_are_never_serialised_or_copied() -> None:
    credentials = Credentials({"MARTES_AUDIT_KEY": SYNTHETIC_AUDIT_KEY})
    with pytest.raises(TypeError):
        pickle.dumps(credentials)
    with pytest.raises(TypeError):
        copy.copy(credentials)
    with pytest.raises(TypeError):
        copy.deepcopy(credentials)
    with pytest.raises(ValueError):
        Credentials({"NOT_A_CREDENTIAL": "x"})


def test_empty_optional_credential_is_not_present(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path, environ=base_environ(MARTES_MP_KEY="")))
    assert not config.credentials.present("MARTES_MP_KEY")
    assert config.credentials.get("MARTES_MP_KEY") is None
