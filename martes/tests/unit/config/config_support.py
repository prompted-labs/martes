"""Shared inputs for the C-01 tests (S-04): policy files, synthetic environments, layer files.

The egress policy files are C-04's (S-05). These tests write files in the S-02 data format
(``src/martes/egress/policy/README.md``) to a temporary directory and pass it as the policy
root, so C-01's reference-by-key rule is exercised against the documented format. Every
credential value here is obviously synthetic.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from martes.config import ConfigSources
from martes.obs import secret_registry

# Synthetic values: 32+ characters, not on the placeholder list. SYNTHETIC_AUDIT_KEY is audit key
# material for tests (``AuditKey(SYNTHETIC_AUDIT_KEY)``, key-file contents); the engine no longer
# reads it from the environment (``MARTES_AUDIT_KEY`` is retired, plan S-41).
SYNTHETIC_AUDIT_KEY = "synthetic-audit-key-0123456789abcdef0123456789"
SYNTHETIC_QDRANT_KEY = "synthetic-qdrant-key-0123456789abcdef012345678"
SYNTHETIC_MP_KEY = "synthetic-mp-key-0123456789abcdef"
BARE_HOST_URL = "http://127.0.0.1:11434"
CONTAINER_URL = "http://host.docker.internal:11434"

REFUSED_ADDRESSES: dict[str, Any] = {
    "schema": "martes.egress.refused-addresses/1",
    "version": 1,
    "iana_checked_on": "2026-11-27",
    "sources": [{"label": "synthetic", "url": "https://example.invalid/", "date": "2026-11-27"}],
    "ipv4": ["10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"],
    "ipv6": ["::1/128", "fc00::/7"],
    "embedded_ipv4_forms": ["::ffff:0:0/96"],
    "site_may_extend": True,
}


def _zone(credentials: str, url_source: str, redirects: str, dns: bool) -> dict[str, Any]:
    return {
        "credentials": credentials,
        "hosts": None,
        "url_source": url_source,
        "redirects": redirects,
        "dns_check": dns,
        "blocklist": dns,
        "max_response_bytes": 1048576,
        "timeout_seconds": 30,
        "rate_limit_per_host_per_minute": None,
        "robots": False,
    }


ZONES: dict[str, Any] = {
    "schema": "martes.egress.zones/2",
    "version": 1,
    "zones": {
        "service": _zone("host_listed", "fixed", "same_host_only", True),
        "daemon": _zone("none", "pinned_daemon", "refused", False),
        "internal": _zone("host_listed", "pinned_internal", "refused", True),
    },
}

DAEMON_BINDING: dict[str, Any] = {
    "schema": "martes.egress.daemon-binding/1",
    "version": 1,
    "endpoint_rule": {
        "bare_host": "loopback",
        "container_profile": "host_gateway_pinned",
        "never": "global_address",
    },
    "strip_headers": ["Authorization"],
    "paths": {
        "/v1/chat/completions": {
            "role_classes": ["remote"],
            "body_allowed": True,
            "pass_required": "GatePass_or_StructuredInputPass",
        },
        "/api/tags": {"role_classes": [], "body_allowed": False, "pass_required": "none"},
    },
}

POLICY_DOCUMENTS: dict[str, dict[str, Any]] = {
    "refused_addresses.json": REFUSED_ADDRESSES,
    "zones.json": ZONES,
    "daemon_binding.json": DAEMON_BINDING,
}


def write_policy(root: Path, documents: dict[str, dict[str, Any]] | None = None) -> Path:
    """Write the three policy files under ``root`` and return it."""
    root.mkdir(parents=True, exist_ok=True)
    for name, document in (POLICY_DOCUMENTS if documents is None else documents).items():
        (root / name).write_text(json.dumps(document, indent=2), encoding="utf-8")
    return root


def base_environ(**extra: str) -> dict[str, str]:
    """A minimal valid engine environment: the endpoint, and the retired audit variable as a stray.

    ``MARTES_AUDIT_KEY`` is never read (the key comes from ``audit.key_file``); it stays here so
    the tests of its retirement start from an environment that still carries it.
    """
    env = {"MARTES_OLLAMA_URL": BARE_HOST_URL, "MARTES_AUDIT_KEY": SYNTHETIC_AUDIT_KEY}
    env.update(extra)
    return env


def write_toml(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def sources(
    tmp: Path,
    *,
    environ: dict[str, str] | None = None,
    site: str | None = None,
    scientist: str | None = None,
    per_query: dict[str, object] | None = None,
    policy_root: Path | None = None,
) -> ConfigSources:
    """``ConfigSources`` over temporary files (an omitted layer is an absent file)."""
    site_path = tmp / "site" / "site.toml"
    scientist_path = tmp / "home" / "scientist.toml"
    if site is not None:
        write_toml(site_path, site)
    if scientist is not None:
        write_toml(scientist_path, scientist)
    return ConfigSources(
        site_path=site_path,
        scientist_path=scientist_path,
        per_query=per_query or {},
        environ=base_environ() if environ is None else environ,
        policy_root=write_policy(tmp / "policy") if policy_root is None else policy_root,
    )


def clear_registry() -> None:
    registry = secret_registry()
    for name in registry.variables:
        registry.register(name, "")
