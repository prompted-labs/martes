"""C-01 environment refusal, ``LOGFIRE_API_KEY`` clearing and the endpoint's static check (S-04).

Design T-3 C-01, T-5, T-4 floor checks 1-2; F-32 (offline part). A refusal names the variable
and never its value: each refused variable here carries a synthetic marker value that must not
appear in the error message, its arguments or its representation.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from config_support import BARE_HOST_URL, CONTAINER_URL, base_environ, sources

from martes.config import (
    ConfigInvalid,
    ConfigLocked,
    EnvironmentRefused,
    check_endpoint,
    is_refused_variable,
    load_config,
)

MARKER = "synthetic-marker-value-7f3e9a1c"
SENTINEL = "placeholder-not-a-real-key"  # the T-8 telemetry sentinel (not a secret)

REFUSED = [
    "OLLAMA_HOST",
    "OLLAMA_BASE_URL",
    "OLLAMA_API_KEY",
    "OLLAMA_ORIGINS",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "MARTES_OLLAMA_KEY",
    "MARTES_OLLAMA_CLOUD_URL",
    "MARTES_OLLAMA_LOCAL_URL",
    "LOGFIRE_BASE_URL",
    "LOGFIRE_CONSOLE",
    "LOGFIRE_SEND_TO_LOGFIRE",
    "LOGFIRE_CREDENTIALS_DIR",
    "LOGFIRE_SOME_FUTURE_SWITCH",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "ollama_host",
]


def _assert_value_free(error: BaseException) -> None:
    assert MARKER not in str(error)
    assert MARKER not in repr(error)
    assert all(MARKER not in str(arg) for arg in error.args)


@pytest.mark.parametrize("name", REFUSED)
def test_each_refused_variable_refuses_startup_naming_only_the_variable(
    tmp_path: Path, name: str
) -> None:
    src = sources(tmp_path, environ=base_environ(**{name: MARKER}))
    with pytest.raises(EnvironmentRefused) as caught:
        load_config(src)
    error = caught.value
    assert isinstance(error, ConfigLocked)
    assert error.key == f"env.{name}"
    assert error.names == (name,)
    assert error.exit_code == 6
    assert error.layer == "environment"
    assert name in str(error)
    _assert_value_free(error)


def test_every_refused_variable_present_is_named(tmp_path: Path) -> None:
    env = base_environ(OPENAI_API_KEY=MARKER, OLLAMA_HOST=MARKER, LOGFIRE_CONSOLE=MARKER)
    with pytest.raises(EnvironmentRefused) as caught:
        load_config(sources(tmp_path, environ=env))
    assert caught.value.names == ("LOGFIRE_CONSOLE", "OLLAMA_HOST", "OPENAI_API_KEY")
    assert caught.value.key == "env.LOGFIRE_CONSOLE"
    _assert_value_free(caught.value)


@pytest.mark.parametrize(
    "name",
    [
        "LOGFIRE_TOKEN",
        "LOGFIRE_API_KEY",
        "MARTES_OLLAMA_URL",
        "MARTES_MP_KEY",
        "PATH",
        "HOME",
        "MARTES_SECRETS_FILE",
    ],
)
def test_allowed_variables_are_not_refused(name: str) -> None:
    assert not is_refused_variable(name)


def test_logfire_api_key_is_cleared_before_telemetry_and_logfire_token_is_kept(
    tmp_path: Path,
) -> None:
    env = base_environ(LOGFIRE_API_KEY=MARKER, LOGFIRE_TOKEN=SENTINEL)
    config = load_config(sources(tmp_path, environ=env))
    assert "LOGFIRE_API_KEY" not in env
    assert env["LOGFIRE_TOKEN"] == SENTINEL
    assert config.credentials.present("LOGFIRE_TOKEN")


def test_refusal_happens_before_any_layer_is_read(tmp_path: Path) -> None:
    # An invalid site layer would be ConfigInvalid; the environment refusal comes first.
    src = sources(tmp_path, environ=base_environ(OLLAMA_HOST=MARKER), site="not = [valid")
    with pytest.raises(EnvironmentRefused):
        load_config(src)


@pytest.mark.parametrize(
    ("url", "form"),
    [
        ("http://127.0.0.1:11434", "loopback"),
        ("http://127.0.0.1:11434/", "loopback"),
        ("http://127.8.9.10:22434", "loopback"),
        ("http://[::1]:11434", "loopback"),
        ("http://localhost:11434", "localhost"),
        ("http://LOCALHOST:11434", "localhost"),
    ],
)
def test_bare_host_endpoint_forms_accepted(url: str, form: str) -> None:
    endpoint = check_endpoint(url, "bare_host")
    assert endpoint.form == form
    assert endpoint.base_url.startswith("http://")


def test_container_endpoint_form_accepted() -> None:
    endpoint = check_endpoint(CONTAINER_URL, "container")
    assert endpoint.form == "host_gateway"
    assert endpoint.base_url == CONTAINER_URL


@pytest.mark.parametrize(
    ("url", "profile", "reason"),
    [
        ("https://ollama.com/v1", "bare_host", "endpoint_scheme"),
        ("http://ollama.com", "bare_host", "endpoint_host"),
        ("http://ollama.example.org:11434", "bare_host", "endpoint_host"),
        ("http://8.8.8.8:11434", "bare_host", "endpoint_host"),
        ("http://192.168.1.10:11434", "bare_host", "endpoint_host"),
        ("http://10.0.0.5:11434", "container", "endpoint_host"),
        ("http://[::ffff:127.0.0.1]:11434", "bare_host", "endpoint_host"),
        ("http://0x7f.0.0.1:11434", "bare_host", "endpoint_host"),
        ("http://host.docker.internal:11434", "bare_host", "endpoint_host"),
        ("http://127.0.0.1:11434", "container", "endpoint_host"),
        ("http://user:pw@127.0.0.1:11434", "bare_host", "endpoint_userinfo"),
        ("http://127.0.0.1:11434/v1", "bare_host", "endpoint_path"),
        ("http://127.0.0.1:11434/?x=1", "bare_host", "endpoint_query"),
        ("http://127.0.0.1:99999", "bare_host", "endpoint_shape"),
        ("ftp://127.0.0.1:11434", "bare_host", "endpoint_scheme"),
    ],
)
def test_endpoint_rule_refuses(url: str, profile: str, reason: str) -> None:
    with pytest.raises(ConfigLocked) as caught:
        check_endpoint(url, profile)  # type: ignore[arg-type]
    assert caught.value.key == "daemon.endpoint"
    assert caught.value.reason_code == reason
    assert caught.value.exit_code == 6


@pytest.mark.parametrize("value", [None, "", "   "])
def test_absent_endpoint_is_invalid(value: str | None) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        check_endpoint(value, "bare_host")
    assert caught.value.key == "env.MARTES_OLLAMA_URL"


def test_load_config_applies_the_endpoint_rule_for_the_effective_profile(tmp_path: Path) -> None:
    site = '[deployment]\nprofile = "container"\n'
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path / "a", site=site))
    assert caught.value.key == "daemon.endpoint"
    env = base_environ(MARTES_OLLAMA_URL=CONTAINER_URL)
    config = load_config(sources(tmp_path / "b", site=site, environ=env))
    assert config.endpoint.form == "host_gateway"
    assert config.profile == "container"
    assert BARE_HOST_URL != CONTAINER_URL


def test_endpoint_is_not_in_the_snapshot(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path))
    for entry in config.snapshot.entries.values():
        assert BARE_HOST_URL not in str(entry.value)
