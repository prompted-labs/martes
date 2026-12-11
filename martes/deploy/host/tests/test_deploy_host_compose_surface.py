"""Offline tests for the compose surface and the S-51 build inputs (plan S-51; A9, A10, NQ-11).

The compose-surface rule is the one mechanical control on martes's own exposure in the container
profile (security ruling CP-S0 s.3, MF-10): no service has ``ports:``, no service runs with
``network_mode: host``, and no service is told to bind a non-loopback address. The rule is
proven on planted compose documents (each fails) and on the real ``deploy/compose.yaml`` (passes).

The build-input tests check, from the ignore files alone, that the engine image ships
``martes/evals/`` and not ``martes/tests/``, that env and key files never enter a context, and
that the audit key file is mounted into the engine only, from outside the data volume (A10).

No docker command runs. The YAML subset parser and the ignore matcher are the ones the deploy
scans use (``tests/scans/deploy/deploy_scans.py``), loaded read-only.

Run from ``martes/``: ``uv run pytest deploy/host/tests``.
"""

# ruff: noqa: S101  (pytest asserts; the repo-wide S101 exemption covers tests/ only)

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

MARTES = Path(__file__).resolve().parents[3]
DEPLOY = MARTES / "deploy"
SCANS_PY = MARTES / "tests" / "scans" / "deploy" / "deploy_scans.py"


def _load_scans() -> ModuleType:
    spec = importlib.util.spec_from_file_location("martes_deploy_scans_s51", SCANS_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["martes_deploy_scans_s51"] = module
    spec.loader.exec_module(module)
    return module


ds: Any = _load_scans()

# --------------------------------------------------------------------------------------------
# The compose-surface rule.
# --------------------------------------------------------------------------------------------

RULE_PORTS = "ports-present"
RULE_HOST_NETWORK = "network-mode-host"
RULE_NON_LOOPBACK_BIND = "non-loopback-bind"

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "[::1]"})
BIND_VARIABLE = re.compile(r"(HOST|BIND|LISTEN|ADDR)", re.IGNORECASE)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WILDCARD = re.compile(r"(?:^|[\s=,/\"'])(?:0\.0\.0\.0|\[?::\]?|\*)(?::\d+)?(?:$|[\s,\"'])")
BIND_FLAG = re.compile(r"(?:--(?:host|bind|listen)(?:=|\s+)|-b\s+)(\S+)")


def _text(value: object) -> str:
    return "" if value is None else str(value)


def _is_loopback(host: str) -> bool:
    host = host.strip().strip("\"'")
    if host in LOOPBACK_HOSTS:
        return True
    return any(host.startswith(prefix + ":") for prefix in ("127.0.0.1", "[::1]"))


def _non_loopback_value(value: str) -> bool:
    """True if a listen-address style value names a wildcard or any non-loopback IP literal."""
    if WILDCARD.search(value):
        return True
    return any(not _is_loopback(match) for match in IPV4.findall(value))


def _environment(service: dict[str, Any]) -> list[tuple[str, str]]:
    raw = service.get("environment")
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, dict):
        pairs = [(str(k), _text(v)) for k, v in raw.items()]
    elif isinstance(raw, list):
        for item in raw:
            name, _, value = _text(item).partition("=")
            pairs.append((name, value))
    return pairs


def _command_words(service: dict[str, Any]) -> str:
    words: list[str] = []
    for key in ("command", "entrypoint"):
        raw = service.get(key)
        if isinstance(raw, list):
            words.extend(_text(w) for w in raw)
        elif raw is not None:
            words.append(_text(raw))
    return " ".join(words)


def scan_compose_surface(text: str) -> list[tuple[str, str]]:
    """``(rule, service)`` for each violation of the compose-surface rule in a compose file."""
    document = ds.parse_yaml_subset(text)
    findings: list[tuple[str, str]] = []
    services = document.get("services") or {}
    for name, raw in services.items():
        service: dict[str, Any] = raw if isinstance(raw, dict) else {}
        if "ports" in service:
            findings.append((RULE_PORTS, name))
        if _text(service.get("network_mode")).strip().lower() == "host":
            findings.append((RULE_HOST_NETWORK, name))
        bound = any(
            BIND_VARIABLE.search(variable) is not None and _non_loopback_value(value)
            for variable, value in _environment(service)
        )
        for flag_value in BIND_FLAG.findall(_command_words(service)):
            bound = bound or not _is_loopback(flag_value.rsplit(":", 1)[0] or flag_value)
        if bound:
            findings.append((RULE_NON_LOOPBACK_BIND, name))
    return findings


CLEAN = """
name: t
services:
  engine:
    image: t-engine:m0
    environment:
      MARTES_OLLAMA_URL: ${MARTES_OLLAMA_URL:-http://host.docker.internal:11434}
    networks:
      - internal
  qdrant:
    image: q@sha256:0000000000000000000000000000000000000000000000000000000000000000
    networks:
      - internal
networks:
  internal:
    internal: true
"""


def planted(service_lines: str) -> str:
    """CLEAN with extra lines added to the ``qdrant`` service."""
    marker = "    networks:\n      - internal\nnetworks:"
    assert marker in CLEAN
    return CLEAN.replace(marker, service_lines + marker, 1)


PLANTED = {
    "ports list": (planted('    ports:\n      - "6333:6333"\n'), [(RULE_PORTS, "qdrant")]),
    "ports loopback list": (
        planted('    ports:\n      - "127.0.0.1:6333:6333"\n'),
        [(RULE_PORTS, "qdrant")],
    ),
    "ports empty": (planted("    ports: []\n"), [(RULE_PORTS, "qdrant")]),
    "host network": (planted("    network_mode: host\n"), [(RULE_HOST_NETWORK, "qdrant")]),
    "host network quoted": (
        planted('    network_mode: "Host"\n'),
        [(RULE_HOST_NETWORK, "qdrant")],
    ),
    "wildcard env": (
        planted("    environment:\n      QDRANT__SERVICE__HOST: 0.0.0.0\n"),
        [(RULE_NON_LOOPBACK_BIND, "qdrant")],
    ),
    "wildcard env v6": (
        planted('    environment:\n      LISTEN_ADDR: "[::]:6333"\n'),
        [(RULE_NON_LOOPBACK_BIND, "qdrant")],
    ),
    "lan address env": (
        planted("    environment:\n      SERVICE_BIND: 192.0.2.10:6333\n"),
        [(RULE_NON_LOOPBACK_BIND, "qdrant")],
    ),
    "daemon wildcard env": (
        planted("    environment:\n      OLLAMA_HOST: 0.0.0.0:11434\n"),
        [(RULE_NON_LOOPBACK_BIND, "qdrant")],
    ),
    "bind flag in command": (
        planted('    command: ["serve", "--host", "0.0.0.0"]\n'),
        [(RULE_NON_LOOPBACK_BIND, "qdrant")],
    ),
    "bind flag with equals": (
        planted('    command: "serve --bind=0.0.0.0:6333"\n'),
        [(RULE_NON_LOOPBACK_BIND, "qdrant")],
    ),
    "two violations": (
        planted('    network_mode: host\n    ports:\n      - "1:1"\n'),
        [(RULE_PORTS, "qdrant"), (RULE_HOST_NETWORK, "qdrant")],
    ),
}


def test_clean_document_passes() -> None:
    assert scan_compose_surface(CLEAN) == []


@pytest.mark.parametrize("name", sorted(PLANTED))
def test_each_planted_surface_violation_fails(name: str) -> None:
    text, expected = PLANTED[name]
    assert scan_compose_surface(text) == expected


def test_loopback_bind_values_are_not_findings() -> None:
    for line in (
        "    environment:\n      SERVICE_HOST: 127.0.0.1\n",
        '    environment:\n      LISTEN_ADDR: "127.0.0.1:6333"\n',
        '    environment:\n      LISTEN_ADDR: "[::1]:6333"\n',
        '    command: ["serve", "--host", "127.0.0.1"]\n',
    ):
        assert scan_compose_surface(planted(line)) == [], line


def test_real_compose_surface_is_clean() -> None:
    text = (DEPLOY / "compose.yaml").read_text(encoding="utf-8")
    assert scan_compose_surface(text) == []


# --------------------------------------------------------------------------------------------
# The audit key mount (A10, NQ-11) and the engine image inputs (A4, NQ-3).
# --------------------------------------------------------------------------------------------

KEY_SOURCE = "${MARTES_AUDIT_KEY_FILE:-./secrets/audit.key}"
KEY_TARGET = "/run/secrets/martes_audit_key"


def real_services() -> dict[str, dict[str, Any]]:
    document = ds.parse_yaml_subset((DEPLOY / "compose.yaml").read_text(encoding="utf-8"))
    return {name: dict(spec) for name, spec in document["services"].items()}


def test_engine_mounts_the_audit_key_file_from_outside_the_data_volume() -> None:
    engine = real_services()["engine"]
    mounts = [m for m in engine["volumes"] if isinstance(m, dict)]
    keys = [m for m in mounts if m.get("target") == KEY_TARGET]
    assert len(keys) == 1
    key = keys[0]
    assert key["type"] == "bind"
    assert key["source"] == KEY_SOURCE
    assert key["bind"] == {"create_host_path": False}
    assert key.get("read_only") is not True  # martes writes the key in place on first use
    # Separate from the data volume: the key target is not under the data directory.
    data = [m for m in mounts if m.get("source") == "martes-data"]
    assert len(data) == 1
    assert not KEY_TARGET.startswith(str(data[0]["target"]).rstrip("/") + "/")
    # The host source is the git-ignored secrets directory, not a volume and not the data mount.
    assert str(key["source"]).startswith("${MARTES_AUDIT_KEY_FILE:-./secrets/")


def test_only_the_engine_mounts_the_audit_key_file() -> None:
    for name, service in real_services().items():
        if name == "engine":
            continue
        for mount in service.get("volumes", []):
            text = str(mount)
            assert "audit" not in text.lower(), name
            assert KEY_TARGET not in text, name


def test_no_service_publishes_a_port_or_uses_the_host_network() -> None:
    for name, service in real_services().items():
        assert "ports" not in service, name
        assert str(service.get("network_mode", "")).lower() != "host", name


def test_the_receiver_is_proving_profile_only_and_has_a_logs_pipeline() -> None:
    receiver = real_services()["otlp-receiver"]
    assert receiver["profiles"] == ["proving"]
    config = (DEPLOY / "otlp-receiver" / "config.yaml").read_text(encoding="utf-8")
    assert re.search(
        r"^\s+logs:\n\s+receivers: \[otlp\]\n\s+exporters: \[file/logs\]", config, re.M
    )


def rules(path: Path) -> list[tuple[bool, str]]:
    return list(ds.parse_dockerignore(path.read_text(encoding="utf-8")))


ENGINE_IGNORE = DEPLOY / "engine" / "Dockerfile.dockerignore"
SHARED_IGNORE = MARTES / ".dockerignore"


@pytest.mark.parametrize("ignore", [ENGINE_IGNORE, SHARED_IGNORE], ids=["engine", "shared"])
def test_env_key_and_finder_files_never_enter_a_context(ignore: Path) -> None:
    parsed = rules(ignore)
    for probe in (
        "deploy/.env",
        "evals/c26_v1/.env",
        "evals/c26_v1/x.env",
        "deploy/secrets/audit.key",
        "src/martes/.DS_Store",
        "tests/.DS_Store",
    ):
        assert ds.ignore_excludes(parsed, probe), probe


def test_the_engine_context_holds_evals_and_not_tests() -> None:
    parsed = rules(ENGINE_IGNORE)
    assert not ds.ignore_excludes(parsed, "evals/README.md")
    assert not ds.ignore_excludes(parsed, "evals/c26_v1/classifier/members.jsonl")
    assert not ds.ignore_excludes(parsed, "src/martes/cli/__init__.py")
    for test_path in ("tests/conftest.py", "tests/unit/test_probe.py", "tests/proving/run.py"):
        assert ds.ignore_excludes(parsed, test_path), test_path
    assert ds.ignore_excludes(parsed, "deploy/compose.yaml")
    assert not ds.ignore_excludes(parsed, "deploy/engine/uv-requirements.txt")


def test_the_engine_dockerfile_copies_evals_and_not_tests() -> None:
    text = (DEPLOY / "engine" / "Dockerfile").read_text(encoding="utf-8")
    copies = [
        line.split()[1:]
        for line in text.splitlines()
        if line.startswith("COPY ") and "--from=" not in line
    ]
    sources = {words[0] for words in copies}
    assert "evals" in sources
    assert not any(source.startswith("tests") for source in sources)


def test_dockerfiles_carry_nothing_that_changes_between_unchanged_builds() -> None:
    for relative in ("engine/Dockerfile", "test-runner/Dockerfile", "otlp-receiver/Dockerfile"):
        code = [
            line
            for line in (DEPLOY / relative).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        body = "\n".join(code)
        assert not re.search(r"^\s*ARG\b", body, re.M), relative
        assert not re.search(r"\bADD\s+https?://", body), relative
        assert not re.search(r"\b(date|SOURCE_DATE_EPOCH|--no-cache)\b", body), relative
        from_lines = [line for line in code if line.startswith("FROM ")]
        for line in from_lines:
            reference = line.split()[1]
            assert reference == "engine_image" or "@sha256:" in reference, (relative, line)
