"""Self-tests for the deploy scans (S-10).

Each scan is proven two ways on fixture trees: it fires, with exact rule, subject and count, on a
planted violation, and it stays silent on a clean tree. The clean tree (``fixtures/clean``) is a
frozen copy of the allowed shape; every violation is that tree with one planted edit, so a test
fails loudly if its edit no longer applies. Env-style files are created at run time, in a
temporary directory, and never stored. These tests say nothing about whether the real compose
file and images pass (the verifier records that at S-14v).
"""

from __future__ import annotations

import gzip
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
CLEAN = HERE / "fixtures" / "clean"
SCANS_PY = HERE.parents[1] / "deploy" / "deploy_scans.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("martes_deploy_scans", SCANS_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["martes_deploy_scans"] = module
    spec.loader.exec_module(module)
    return module


ds: Any = _load()

Expected = dict[tuple[str, str, str], int]  # (scan id, rule id, subject) -> count
COMPOSE = "deploy/compose.yaml"
DIGEST = "sha256:" + "ab" * 32


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A writable copy of the clean fixture tree (the analogue of ``martes/``)."""
    target = tmp_path / "martes"
    shutil.copytree(CLEAN, target)
    return target


def run_static(tree: Path) -> Expected:
    findings = ds.scan_static(
        tree / COMPOSE, tree / "src/martes/obs/schema/log_rotation.json", None, root=tree
    )
    result: Expected = {}
    for finding in findings:
        result[(finding.scan, finding.rule, finding.subject)] = finding.count
    return result


def edit(tree: Path, relative: str, old: str, new: str, *, service: str | None = None) -> None:
    """Replace ``old`` with ``new`` once, inside one service block if ``service`` is given."""
    path = tree / relative
    text = path.read_text(encoding="utf-8")
    lo, hi = 0, len(text)
    if service is not None:
        match = re.search(rf"^  {re.escape(service)}:\n(?:    .*\n|\n)*", text, re.MULTILINE)
        assert match is not None, f"no service block {service}"
        lo, hi = match.span()
    block = text[lo:hi]
    assert block.count(old) == 1, f"edit target not unique or absent: {old!r}"
    path.write_text(text[:lo] + block.replace(old, new) + text[hi:], encoding="utf-8")


def add_external_service(tree: Path, name: str, image: str) -> None:
    """Append one scan-clean, non-built service.

    Every service in the clean tree is a locally built image now, so the image-pin rules need a
    subject that is deliberately not built: this block carries every hardening key and is added
    only inside the one test that exercises those rules.
    """
    block = (
        f"  {name}:\n"
        f"    image: {image}\n"
        "    networks:\n"
        "      - internal\n"
        '    user: "10001:10001"\n'
        "    read_only: true\n"
        "    cap_drop:\n"
        "      - ALL\n"
        "    security_opt:\n"
        "      - no-new-privileges:true\n"
        "    mem_limit: 256m\n"
        "    cpus: 1.0\n"
        "    pids_limit: 64\n"
        "    logging:\n"
        "      driver: json-file\n"
        "      options:\n"
        '        max-size: "5m"\n'
        '        max-file: "2"\n'
        '        compress: "false"\n'
    )
    edit(tree, COMPOSE, "\nnetworks:\n", block + "\nnetworks:\n")


# --------------------------------------------------------------------------------------------
# The YAML subset parser.
# --------------------------------------------------------------------------------------------


def test_deploy_parser_reads_every_shape_the_compose_file_uses() -> None:
    document = ds.parse_yaml_subset(
        "\n".join(
            [
                "# comment",
                "name: martes",
                "services:",
                "  a:",
                '    image: "x:1@sha256:abc" # trailing comment',
                "    cpus: 2.0",
                "    pids_limit: 256",
                "    read_only: true",
                "    env_file:",
                "      - path: ${V:-/dev/null}",
                "        required: false",
                "    environment:",
                "      KEY:",
                '      OTHER: "${X:?needs: a value}"',
                "    cap_drop:",
                "    - ALL",
                "    tmpfs:",
                "      - /tmp:rw,size=64m",
                "    ports: []",
                "networks:",
                "  egress: {}",
                "",
            ]
        )
    )
    service = document["services"]["a"]
    assert document["name"] == "martes"
    assert service["image"] == "x:1@sha256:abc"
    assert service["cpus"] == 2.0 and service["pids_limit"] == 256
    assert service["read_only"] is True
    assert service["env_file"] == [{"path": "${V:-/dev/null}", "required": False}]
    assert service["environment"] == {"KEY": None, "OTHER": "${X:?needs: a value}"}
    assert service["cap_drop"] == ["ALL"] and service["ports"] == []
    assert service["tmpfs"] == ["/tmp:rw,size=64m"]  # noqa: S108 (a parsed string, not a path used)
    assert document["networks"] == {"egress": {}}


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("a: &anchor 1\n", "unsupported-construct"),
        ("a: *alias\n", "unsupported-construct"),
        ("a:\n  <<: x\n", "merge-key"),
        ("a: |\n  text\n", "unsupported-construct"),
        ("a: {b: 1}\n", "flow-collection"),
        ("a: 1\na: 2\n", "duplicate-key"),
        ("a:\n\tb: 1\n", "tab-indent"),
        ("a: 1\n---\nb: 2\n", "multi-document"),
        ('a: "open\n', "multi-line-or-unterminated-scalar"),
        ("a: b: c\n", "nested-mapping-on-one-line"),
    ],
)
def test_deploy_parser_refuses_constructs_outside_its_subset(text: str, reason: str) -> None:
    with pytest.raises(ds.YamlSubsetError) as caught:
        ds.parse_yaml_subset(text)
    assert caught.value.reason == reason


def test_deploy_parser_error_carries_no_content() -> None:
    with pytest.raises(ds.YamlSubsetError) as caught:
        ds.parse_yaml_subset("secret_looking: &MARTES_KEY_VALUE_9f3a\n")
    assert "9f3a" not in str(caught.value)


# --------------------------------------------------------------------------------------------
# The ignore-file matcher (Docker's last-match-wins rule).
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("patterns", "path", "excluded"),
    [
        (["**/.env"], "deploy/.env", True),
        (["**/.env"], ".env", True),
        ([".env"], "deploy/.env", False),  # a bare pattern matches at the context root only
        (["*.env"], "prod.env", True),
        (["*.env"], "tests/prod.env", False),
        (["**/*.env"], "tests/prod.env", True),
        (["deploy/*"], "deploy/engine/x", True),  # a parent directory match excludes the child
        (
            ["deploy/*", "!deploy/engine/", "deploy/engine/*", "!deploy/engine/uv.txt"],
            "deploy/engine/uv.txt",
            False,
        ),
        (
            ["deploy/*", "!deploy/engine/", "deploy/engine/*", "!deploy/engine/uv.txt"],
            "deploy/engine/Dockerfile",
            True,
        ),
        (
            ["deploy/*", "!deploy/engine/", "deploy/engine/*", "!deploy/engine/uv.txt", "**/.env"],
            "deploy/engine/.env",
            True,
        ),
        (["tests"], "tests/unit/test_a.py", True),
        (["tests/staging"], "tests/unit/test_a.py", False),
        (["*", "!deploy/otlp-receiver/config.yaml"], "deploy/otlp-receiver/config.yaml", False),
        (["*", "!deploy/otlp-receiver/config.yaml"], "src/x.py", True),
    ],
)
def test_deploy_ignore_matcher_follows_docker_semantics(
    patterns: list[str], path: str, excluded: bool
) -> None:
    rules = ds.parse_dockerignore("\n".join(patterns))
    assert ds.ignore_excludes(rules, path) is excluded


# --------------------------------------------------------------------------------------------
# DS-COMPOSE, DS-DOCKERFILE and DS-DOCKERIGNORE on the clean tree and planted violations.
# --------------------------------------------------------------------------------------------


def test_deploy_static_scans_are_silent_on_the_clean_tree(tree: Path) -> None:
    assert run_static(tree) == {}


def test_deploy_compose_planted_ports_and_host_network_are_caught(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        "    networks:\n      - internal\n",
        '    ports:\n      - "6333:6333"\n      - "6334:6334"\n    network_mode: host\n'
        "    networks:\n      - internal\n",
        service="qdrant",
    )
    assert run_static(tree) == {
        ("DS-COMPOSE", "ports-present", "qdrant"): 2,
        ("DS-COMPOSE", "host-network", "qdrant"): 1,
    }


def test_deploy_compose_empty_ports_key_is_still_a_ports_entry(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        '    user: "10001:10001"\n',
        '    user: "10001:10001"\n    ports: []\n',
        service="engine",
    )
    assert run_static(tree) == {("DS-COMPOSE", "ports-present", "engine"): 1}


@pytest.mark.parametrize(
    ("service", "old", "new", "expected"),
    [
        ("engine", '    user: "10001:10001"\n', "    user: root\n", {"runs-as-root": 1}),
        ("engine", '    user: "10001:10001"\n', "", {"runs-as-root": 1}),
        ("qdrant", "    read_only: true\n", "    read_only: false\n", {"root-fs-writable": 1}),
        ("otlp-receiver", "    cap_drop:\n      - ALL\n", "", {"cap-drop-all-missing": 1}),
        (
            "otlp-receiver",
            "    security_opt:\n      - no-new-privileges:true\n",
            "",
            {"no-new-privileges-missing": 1},
        ),
        (
            "otlp-receiver",
            "    mem_limit: 256m\n    cpus: 1.0\n    pids_limit: 128\n",
            "",
            {"memory-limit-missing": 1, "cpu-limit-missing": 1, "pids-limit-missing": 1},
        ),
        (
            "otlp-receiver",
            "    pids_limit: 128\n",
            "    pids_limit: -1\n",
            {"pids-limit-missing": 1},
        ),
        (
            "qdrant",
            "    cap_drop:\n",
            "    privileged: true\n    cap_drop:\n",
            {"privileged-setting": 1},
        ),
        ("qdrant", "    cap_drop:\n", "    pid: host\n    cap_drop:\n", {"privileged-setting": 1}),
        (
            "qdrant",
            "    cap_drop:\n",
            "    cap_add:\n      - NET_ADMIN\n    cap_drop:\n",
            {"privileged-setting": 1},
        ),
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - /Users/someone/.ollama:/root/.ollama\n",
            {"daemon-home-mount": 1, "bind-source-not-allowlisted": 1},
        ),
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            {"docker-socket-mount": 1, "bind-source-not-allowlisted": 1},
        ),
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - /:/host\n",
            {"broad-host-mount": 1, "bind-source-not-allowlisted": 1},
        ),
        (
            "qdrant",
            '        max-file: "3"\n',
            '        max-file: "9"\n',
            {"log-cap-exceeds-data": 1},
        ),
        (
            "qdrant",
            "      driver: json-file\n",
            "      driver: syslog\n",
            {"log-driver-not-json-file": 1},
        ),
        (
            "otlp-receiver",
            '      options:\n        max-size: "5m"\n        max-file: "2"\n'
            '        compress: "false"\n',
            "",
            {"log-rotation-missing": 1},
        ),
        (
            "test-runner",
            '    user: "10001:10001"\n',
            '    user: "10001:10001"\n    env_file:\n'
            "      - path: ${MARTES_SECRETS_FILE:-/dev/null}\n        required: false\n",
            {"env-file-outside-engine": 1},
        ),
        (
            "engine",
            "path: ${MARTES_SECRETS_FILE:-/dev/null}",
            "path: ./.env",
            {"env-file-not-optional-secrets-path": 1},
        ),
        (
            "engine",
            "        required: false\n",
            "        required: true\n",
            {"env-file-not-optional-secrets-path": 1},
        ),
        (
            "engine",
            "      MARTES_OLLAMA_URL:",
            "      MARTES_MP_KEY: not-a-real-key\n      MARTES_OLLAMA_URL:",
            {"credential-literal": 1},
        ),
        (
            "engine",
            "      MARTES_OLLAMA_URL:",
            '      SOME_FLAG: "1"\n      MARTES_OLLAMA_URL:',
            {"environment-not-declared": 1},
        ),
        (
            "engine",
            "      MARTES_OLLAMA_URL:",
            "      OLLAMA_HOST: x\n      MARTES_OLLAMA_URL:",
            {"environment-refused-variable": 1, "environment-not-declared": 1},
        ),
        (
            "engine",
            "      MARTES_OLLAMA_URL:",
            '      OTEL_SDK_DISABLED: "true"\n      MARTES_OLLAMA_URL:',
            {"environment-refused-variable": 1, "environment-not-declared": 1},
        ),
        (
            "engine",
            "      MARTES_OLLAMA_URL:",
            "      MARTES_PROVING_STEP:\n      MARTES_OLLAMA_URL:",
            {"proving-variable-outside-test-runner": 1, "environment-not-declared": 1},
        ),
        (
            "test-runner",
            "      MARTES_PROVING_STEP:\n",
            "      MARTES_PROVING_STEP:\n      MARTES_MP_KEY:\n",
            {"credential-in-test-runner": 1},
        ),
        ("otlp-receiver", "    profiles:\n      - proving\n", "", {"proving-profile-missing": 1}),
        (
            "qdrant",
            "    networks:\n      - internal\n",
            "    networks:\n      - internal\n      - egress\n",
            {"not-internal-only": 1},
        ),
        ("qdrant", "    networks:\n      - internal\n", "", {"networks-undeclared": 1}),
        (
            "engine",
            "      - egress\n",
            "      - egress\n      - somewhere\n",
            {"unknown-network": 1},
        ),
        (
            "engine",
            '    user: "10001:10001"\n',
            '    user: "10001:10001"\n    entrypoint: ["python", "-m", "martes.cli"]\n',
            {"entrypoint-not-filtered": 1},
        ),
        (
            "engine",
            '    user: "10001:10001"\n',
            '    user: "10001:10001"\n    extends:\n      file: other.yaml\n      service: x\n',
            {"extends-present": 1},
        ),
    ],
)
def test_deploy_compose_planted_violation_is_caught(
    tree: Path, service: str, old: str, new: str, expected: dict[str, int]
) -> None:
    edit(tree, COMPOSE, old, new, service=service)
    assert run_static(tree) == {("DS-COMPOSE", rule, service): n for rule, n in expected.items()}


def test_deploy_compose_unpinned_external_image_is_caught(tree: Path) -> None:
    """Every shipped service is a built image; the digest rule still bites a non-built one."""
    add_external_service(tree, "external-probe", "qdrant/qdrant:v1.20.1")
    assert run_static(tree) == {("DS-COMPOSE", "image-not-digest-pinned", "external-probe"): 1}


def test_deploy_compose_ollama_service_is_caught(tree: Path) -> None:
    add_external_service(tree, "external-probe", "ollama/ollama:0.1@" + DIGEST)
    assert run_static(tree) == {("DS-COMPOSE", "ollama-service", "external-probe"): 1}


def test_deploy_compose_data_volume_is_read_only_and_only_on_the_test_runner(tree: Path) -> None:
    mount = "        target: /sinks/data\n        read_only: true\n"
    # Writable in the test-runner: caught.
    edit(tree, COMPOSE, mount, "        target: /sinks/data\n", service="test-runner")
    assert run_static(tree) == {
        ("DS-COMPOSE", "data-volume-writable-in-test-runner", "test-runner"): 1
    }
    # The string form with :ro is accepted.
    edit(
        tree,
        COMPOSE,
        "      - type: volume\n        source: martes-data\n        target: /sinks/data\n",
        "      - martes-data:/sinks/data:ro\n",
        service="test-runner",
    )
    assert run_static(tree) == {}
    # The data volume on any other service: caught, read-only or not.
    edit(
        tree,
        COMPOSE,
        "    volumes:\n",
        "    volumes:\n      - martes-data:/d:ro\n",
        service="qdrant",
    )
    assert run_static(tree) == {
        ("DS-COMPOSE", "data-volume-mounted-outside-engine-and-test-runner", "qdrant"): 1
    }


@pytest.mark.parametrize(
    ("service", "old", "new", "expected"),
    [
        # V14-03: bind sources are an exact allow-list.
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - ..:/src\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - ./.env:/e:ro\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - ../..:/up\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - /etc:/etc:ro\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "engine",
            "        read_only: true\n        bind:",
            "        bind:",
            {"bind-source-not-allowlisted": 1},
        ),  # the site layer must be read-only
        (
            "engine",
            "      - type: volume\n        source: martes-data\n",
            "      - type: bind\n        source: ../tests\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "test-runner",
            "        source: ../tests/staging\n",
            "        source: ../tests\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "qdrant",
            "    volumes:\n",
            "    volumes:\n      - ./data:/d\n",
            {"bind-source-not-allowlisted": 1},
        ),
        # V14-03: the env_file default must be /dev/null.
        (
            "engine",
            "path: ${MARTES_SECRETS_FILE:-/dev/null}",
            "path: ${MARTES_SECRETS_FILE:-./.env}",
            {"env-file-not-optional-secrets-path": 1},
        ),
        (
            "engine",
            "path: ${MARTES_SECRETS_FILE:-/dev/null}",
            "path: ${MARTES_SECRETS_FILE}",
            {"env-file-not-optional-secrets-path": 1},
        ),
        # V14-03: the uid is parsed as an integer.
        ("engine", '    user: "10001:10001"\n', '    user: "00:0"\n', {"runs-as-root": 1}),
        ("engine", '    user: "10001:10001"\n', '    user: "000"\n', {"runs-as-root": 1}),
        ("engine", '    user: "10001:10001"\n', '    user: "10001:0"\n', {"runs-as-root": 1}),
        ("engine", '    user: "10001:10001"\n', '    user: "10001:root"\n', {"runs-as-root": 1}),
        # S28-07: keys the scan does not know are reported (an allow-list).
        (
            "engine",
            '    user: "10001:10001"\n',
            '    user: "10001:10001"\n    volumes_from:\n      - qdrant\n'
            '    expose:\n      - "80"\n',
            {"unknown-service-key": 2},
        ),
    ],
)
def test_deploy_compose_fix_round_one_violations_are_caught(
    tree: Path, service: str, old: str, new: str, expected: dict[str, int]
) -> None:
    edit(tree, COMPOSE, old, new, service=service)
    assert run_static(tree) == {("DS-COMPOSE", rule, service): n for rule, n in expected.items()}


@pytest.mark.parametrize(
    "spelling",
    [r'"\x70orts"', r'"p\u006frts"', r'"\160orts"', r'"por\ts"', r'"ports\n"'],
)
def test_deploy_compose_escaped_quoted_keys_fail_closed(tree: Path, spelling: str) -> None:
    # S28-07: a real YAML loader decodes these spellings to `ports`; the scan must not read them
    # as some other key. It refuses the escape, so the whole file is reported.
    edit(
        tree,
        COMPOSE,
        '    user: "10001:10001"\n',
        f'    user: "10001:10001"\n    {spelling}:\n      - "80:80"\n',
        service="engine",
    )
    assert run_static(tree) == {("DS-COMPOSE", "unparsed-compose", ""): 1}


def test_deploy_compose_plain_quoted_forbidden_key_is_still_a_finding(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        '    user: "10001:10001"\n',
        '    user: "10001:10001"\n    "network_mode": host\n',
        service="engine",
    )
    assert run_static(tree) == {("DS-COMPOSE", "host-network", "engine"): 1}


def test_deploy_parser_decodes_only_the_two_escapes_it_knows() -> None:
    assert ds.parse_yaml_subset('a: "x\\"y\\\\z"\n') == {"a": 'x"y\\z'}
    with pytest.raises(ds.YamlSubsetError) as caught:
        ds.parse_yaml_subset('"\\x70orts": 1\n')
    assert caught.value.reason == "unsupported-escape"


# --------------------------------------------------------------------------------------------
# DS-BUILD-BACKEND (S28-03) and the engine Dockerfile's build rules.
# --------------------------------------------------------------------------------------------

PYPROJECT = "pyproject.toml"
BUILD_REQS = "deploy/engine/build-requirements.txt"


@pytest.mark.parametrize(
    ("requires", "expected"),
    [
        ('["hatchling"]', {"build-requires-unpinned": 1}),
        ('["hatchling>=1.33"]', {"build-requires-unpinned": 1}),
        (
            '["hatchling==1.33.0", "setuptools"]',
            {
                "build-requires-unpinned": 1,
            },
        ),
        ('["hatchling==1.30.0"]', {"build-requires-not-in-hashed-file": 1}),
        ('["hatchling==1.33.0", "wheel==0.46.0"]', {"build-requires-not-in-hashed-file": 1}),
    ],
)
def test_deploy_build_backend_requires_must_be_pinned_and_in_the_hashed_file(
    tree: Path, requires: str, expected: dict[str, int]
) -> None:
    (tree / PYPROJECT).write_text(f'[build-system]\nrequires = {requires}\nbuild-backend = "x"\n')
    assert run_static(tree) == {("DS-BUILD-BACKEND", rule, ""): n for rule, n in expected.items()}


def test_deploy_build_backend_hashed_file_entry_without_a_hash(tree: Path) -> None:
    path = tree / BUILD_REQS
    text = path.read_text(encoding="utf-8")
    marker = "pluggy==1.7.0 \\\n"
    assert marker in text
    # Drop pluggy's hashes: its block is the marker line plus indented --hash lines.
    start = text.index(marker)
    end = text.index("\n", start) + 1
    while text.startswith("    --hash", end):
        end = text.index("\n", end) + 1
    path.write_text(text[:start] + "pluggy==1.7.0\n" + text[end:], encoding="utf-8")
    assert run_static(tree) == {
        ("DS-BUILD-BACKEND", "build-requirements-entry-without-hash", ""): 1
    }
    path.unlink()
    assert ("DS-BUILD-BACKEND", "build-requirements-missing", "") in run_static(tree)


def test_deploy_build_backend_unreadable_pyproject_is_a_finding(tree: Path) -> None:
    (tree / PYPROJECT).write_text("not toml [", encoding="utf-8")
    assert run_static(tree) == {("DS-BUILD-BACKEND", "build-system-unreadable", ""): 1}


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("--no-build-isolation ", "", {"build-isolation-not-disabled": 1}),
        (
            "RUN uv sync --frozen --no-dev --no-install-project",
            "RUN uv sync --frozen --no-dev",
            {"build-isolation-not-disabled": 1},
        ),
        (
            "&& pip install --only-binary=:all: --require-hashes -r /tmp/build-requirements.txt",
            "&& pip install --only-binary=:all: -r /tmp/build-requirements.txt",
            {"build-backend-not-hash-installed": 1},
        ),
    ],
)
def test_deploy_engine_dockerfile_build_isolation_and_hash_install(
    tree: Path, old: str, new: str, expected: dict[str, int]
) -> None:
    edit(tree, "deploy/engine/Dockerfile", old, new)
    assert run_static(tree) == {
        ("DS-DOCKERFILE", rule, "engine"): n for rule, n in expected.items()
    }


# --------------------------------------------------------------------------------------------
# DS-OTLP-CONFIG (S28-04).
# --------------------------------------------------------------------------------------------

OTLP = "deploy/otlp-receiver/config.yaml"


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        (
            "    logs:\n      receivers: [otlp]\n      exporters: [file/logs]\n",
            "",
            {"logs-pipeline-missing": 1},
        ),
        (
            "      exporters: [file/logs]\n",
            "      exporters: [file]\n",
            {"logs-share-file-with-traces": 1},
        ),
        (
            "  file/logs:\n",
            "  debug:\n    verbosity: detailed\n  file/logs:\n",
            {"non-file-exporter": 1},
        ),
        ("      level: warn\n", "      level: debug\n", {"collector-log-level-too-verbose": 1}),
        # Per-run output (find->fix L2): both files under /data/${env:MARTES_RUN_ID}/.
        (
            "    path: /data/${env:MARTES_RUN_ID}/spans.jsonl\n",
            "    path: /data/spans.jsonl\n",
            {"otlp-output-not-per-run": 1},
        ),
        (
            "    path: /data/${env:MARTES_RUN_ID}/logs.jsonl\n",
            "    path: /data/${env:MARTES_RUN_ID}/x/logs.jsonl\n",
            {"otlp-output-not-per-run": 1},
        ),
        (
            "    path: /data/${env:MARTES_RUN_ID}/spans.jsonl\n    create_directory: true\n",
            "    path: /data/${env:MARTES_RUN_ID}/spans.jsonl\n",
            {"otlp-run-directory-not-created": 1},
        ),
    ],
)
def test_deploy_otlp_config_planted_violation_is_caught(
    tree: Path, old: str, new: str, expected: dict[str, int]
) -> None:
    edit(tree, OTLP, old, new)
    assert run_static(tree) == {("DS-OTLP-CONFIG", rule, ""): n for rule, n in expected.items()}


@pytest.mark.parametrize(
    "replacement",
    [
        "",  # absent
        "    create_directory: false\n",
        '    create_directory: "true"\n',  # a truthy string is not the boolean true (V14-21, X08)
        "    create_directory: 1\n",
        "    create_directory: yes-please\n",
    ],
)
def test_deploy_otlp_config_create_directory_must_be_the_boolean_true(
    tree: Path, replacement: str
) -> None:
    edit(
        tree,
        OTLP,
        "    path: /data/${env:MARTES_RUN_ID}/spans.jsonl\n    create_directory: true\n",
        "    path: /data/${env:MARTES_RUN_ID}/spans.jsonl\n" + replacement,
    )
    assert run_static(tree) == {("DS-OTLP-CONFIG", "otlp-run-directory-not-created", ""): 1}


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        (
            "      MARTES_RUN_ID: ${MARTES_RUN_ID:-unassigned}\n",
            "",
            {"otlp-receiver-run-id-not-defaulted": 1},
        ),
        (
            "      MARTES_RUN_ID: ${MARTES_RUN_ID:-unassigned}\n",
            "      MARTES_RUN_ID: ${MARTES_RUN_ID}\n",
            {"otlp-receiver-run-id-not-defaulted": 1},
        ),
        (
            "      MARTES_RUN_ID: ${MARTES_RUN_ID:-unassigned}\n",
            "      MARTES_RUN_ID: ${MARTES_RUN_ID:-unassigned}\n      MARTES_OTHER: x\n",
            {"environment-not-declared": 1},
        ),
    ],
)
def test_deploy_compose_otlp_receiver_run_id_is_declared_with_a_default(
    tree: Path, old: str, new: str, expected: dict[str, int]
) -> None:
    edit(tree, COMPOSE, old, new, service="otlp-receiver")
    assert run_static(tree) == {("DS-COMPOSE", r, "otlp-receiver"): n for r, n in expected.items()}


def test_deploy_otlp_config_missing_is_reported(tree: Path) -> None:
    (tree / OTLP).unlink()
    assert run_static(tree) == {("DS-OTLP-CONFIG", "otlp-config-missing", ""): 1}


# --------------------------------------------------------------------------------------------
# V14-09: the sections outside `services` are default-deny.
# --------------------------------------------------------------------------------------------

DATA_VOLUME_LINE = "  martes-data: {}\n"
EGRESS_LINE = "  egress: {}\n"


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        # A named volume that bind-mounts a host path through driver_opts (the finding itself).
        (
            DATA_VOLUME_LINE,
            "  martes-data:\n    driver: local\n    driver_opts:\n      type: none\n"
            "      o: bind\n      device: /Users/someone\n",
            {("volume-override", "martes-data"): 1},
        ),
        (
            DATA_VOLUME_LINE,
            "  martes-data:\n    external: true\n",
            {("volume-override", "martes-data"): 1},
        ),
        (
            DATA_VOLUME_LINE,
            "  martes-data:\n    name: other-volume\n",
            {("volume-override", "martes-data"): 1},
        ),
        (
            DATA_VOLUME_LINE,
            "  martes-data:\n    labels:\n      a: b\n",
            {("volume-override", "martes-data"): 1},
        ),
        (
            DATA_VOLUME_LINE,
            DATA_VOLUME_LINE + "  hostmount: {}\n",
            {("volume-not-allowlisted", "hostmount"): 1},
        ),
        (
            DATA_VOLUME_LINE,
            DATA_VOLUME_LINE + "  hostmount:\n    driver_opts:\n      o: bind\n",
            {("volume-not-allowlisted", "hostmount"): 1},
        ),
        # Networks.
        (EGRESS_LINE, "  egress:\n    driver: macvlan\n", {("network-override", "egress"): 1}),
        (EGRESS_LINE, "  egress:\n    external: true\n", {("network-override", "egress"): 1}),
        (EGRESS_LINE, EGRESS_LINE + "  evil: {}\n", {("network-not-allowlisted", "evil"): 1}),
        (
            "    internal: true\n",
            "    internal: true\n    driver: bridge\n",
            {("network-override", "internal"): 1},
        ),
        # Other top-level sections: configs, secrets, extension fields.
        (
            "\nnetworks:\n  egress",
            "\nconfigs:\n  c:\n    file: ./x\nnetworks:\n  egress",
            {("unknown-top-level-key", ""): 1},
        ),
        (
            "\nnetworks:\n  egress",
            "\nsecrets:\n  s:\n    file: ./x\nnetworks:\n  egress",
            {("unknown-top-level-key", ""): 1},
        ),
        (
            "\nnetworks:\n  egress",
            "\nx-common:\n  user: root\nnetworks:\n  egress",
            {("unknown-top-level-key", ""): 1},
        ),
        (
            "\nnetworks:\n  egress",
            "\nmodels:\n  m: {}\nx-b: {}\nnetworks:\n  egress",
            {("unknown-top-level-key", ""): 2},
        ),
    ],
)
def test_deploy_compose_top_level_sections_are_default_deny(
    tree: Path, old: str, new: str, expected: dict[tuple[str, str], int]
) -> None:
    edit(tree, COMPOSE, old, new)
    assert run_static(tree) == {("DS-COMPOSE", rule, sub): n for (rule, sub), n in expected.items()}


def test_deploy_compose_top_level_sections_that_are_not_mappings(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        "volumes:\n  martes-data: {}\n  martes-qdrant: {}\n  martes-admit: {}\n"
        "  martes-spool: {}\n  otlp-received: {}\n",
        "volumes: [data]\n",
    )
    assert run_static(tree) == {("DS-COMPOSE", "volume-section-not-a-mapping", ""): 1}


def test_deploy_compose_extension_fields_and_merge_keys_cannot_smuggle_a_service_key(
    tree: Path,
) -> None:
    # An x- key inside a service is an unknown key, so it is reported.
    edit(
        tree,
        COMPOSE,
        '    user: "10001:10001"\n',
        '    user: "10001:10001"\n    x-extra: {}\n',
        service="qdrant",
    )
    assert run_static(tree) == {("DS-COMPOSE", "unknown-service-key", "qdrant"): 1}
    # A merge key or an anchor never gets as far as being read as a service key: fail closed.
    edit(tree, COMPOSE, "    x-extra: {}\n", "    <<:\n      ports: []\n", service="qdrant")
    assert run_static(tree) == {("DS-COMPOSE", "unparsed-compose", ""): 1}
    edit(tree, COMPOSE, "    <<:\n      ports: []\n", "    user: *shared\n", service="qdrant")
    assert run_static(tree) == {("DS-COMPOSE", "unparsed-compose", ""): 1}


# --------------------------------------------------------------------------------------------
# Find->fix L1 (D4): `compose run` and `compose up` never build, re-tag or pull a local image.
# --------------------------------------------------------------------------------------------

ENGINE_BUILD = "    build:\n      context: ..\n      dockerfile: deploy/engine/Dockerfile\n"
RUNNER_BUILD = (
    "    build:\n      context: ..\n      dockerfile: deploy/test-runner/Dockerfile\n"
    "      additional_contexts:\n        engine_image: service:engine\n"
)


@pytest.mark.parametrize(
    ("service", "old", "new", "expected"),
    [
        (
            "engine",
            "    pull_policy: never\n",
            "    pull_policy: never\n" + ENGINE_BUILD,
            {"build-section-present": 1},
        ),
        (
            "test-runner",
            "    pull_policy: never\n",
            "    pull_policy: never\n" + RUNNER_BUILD,
            {"build-section-present": 1, "build-context-service-source": 1},
        ),
        (
            "test-runner",
            "    pull_policy: never\n",
            "    pull_policy: never\n    build:\n      context: ..\n"
            "      dockerfile: deploy/test-runner/Dockerfile\n      additional_contexts:\n"
            "        - engine_image=service:engine\n",
            {"build-section-present": 1, "build-context-service-source": 1},
        ),
        ("engine", "    pull_policy: never\n", "", {"built-image-pull-policy-not-never": 1}),
        (
            "otlp-receiver",
            "    pull_policy: never\n",
            "    pull_policy: missing\n",
            {"built-image-pull-policy-not-never": 1},
        ),
        (
            "test-runner",
            "    pull_policy: never\n",
            "    pull_policy: always\n",
            {"built-image-pull-policy-not-never": 1},
        ),
        (
            "engine",
            "    image: martes-engine:m0\n    pull_policy: never\n",
            "",
            {"built-service-without-image": 1, "built-image-pull-policy-not-never": 1},
        ),
        # The recordings mount is read-only and exact.
        (
            "test-runner",
            "        target: /opt/martes/tests/recordings\n        read_only: true\n",
            "        target: /opt/martes/tests/recordings\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "test-runner",
            "        source: ../tests/recordings\n",
            "        source: ../tests\n",
            {"bind-source-not-allowlisted": 1},
        ),
        (
            "engine",
            "        target: /var/lib/martes\n",
            "        target: /var/lib/martes\n      - ../tests/recordings:/r:ro\n",
            {"bind-source-not-allowlisted": 1},
        ),
    ],
)
def test_deploy_compose_run_and_up_can_never_build(
    tree: Path, service: str, old: str, new: str, expected: dict[str, int]
) -> None:
    edit(tree, COMPOSE, old, new, service=service)
    assert run_static(tree) == {("DS-COMPOSE", rule, service): n for rule, n in expected.items()}


def test_deploy_dockerignore_recordings_must_not_be_a_build_input(tree: Path) -> None:
    edit(tree, ".dockerignore", "tests/recordings\n", "")
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "runtime-only-path-enters-context", "test-runner"): 1
    }
    edit(tree, ".dockerignore", "tests/staging\n", "")
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "runtime-only-path-enters-context", "test-runner"): 2,
        ("DS-DOCKERIGNORE", "missing-exclusion", "test-runner"): 1,
        ("DS-DOCKERIGNORE", "env-path-enters-context", "test-runner"): 1,
    }


def test_deploy_test_runner_dockerfile_still_builds_from_the_named_engine_context(
    tree: Path,
) -> None:
    # The named context is the only unpinned FROM allowed, and only for the test-runner.
    edit(
        tree,
        "deploy/test-runner/Dockerfile",
        "FROM engine_image AS test-runner",
        "FROM martes-engine:m0 AS test-runner",
    )
    assert run_static(tree) == {
        ("DS-DOCKERFILE", "from-not-digest-pinned", "test-runner"): 1,
        ("DS-DOCKERFILE", "test-runner-not-from-engine", "test-runner"): 1,
    }


def test_deploy_compose_internal_network_flag_is_checked(tree: Path) -> None:
    edit(tree, COMPOSE, "    internal: true\n", "    internal: false\n")
    assert run_static(tree) == {("DS-COMPOSE", "internal-network-not-internal", ""): 1}


def test_deploy_compose_include_and_unparsed_shapes_fail_closed(tree: Path) -> None:
    path = tree / COMPOSE
    original = path.read_text(encoding="utf-8")
    path.write_text(original + "include:\n  - other.yaml\n", encoding="utf-8")
    assert run_static(tree) == {("DS-COMPOSE", "include-present", ""): 1}
    path.write_text(original + "x-common: &common\n  user: root\n", encoding="utf-8")
    assert run_static(tree) == {("DS-COMPOSE", "unparsed-compose", ""): 1}


def test_deploy_compose_without_services_is_reported(tree: Path) -> None:
    (tree / COMPOSE).write_text("name: martes\n", encoding="utf-8")
    assert run_static(tree) == {("DS-COMPOSE", "no-services", ""): 1}


@pytest.mark.parametrize(
    ("relative", "old", "new", "expected"),
    [
        (
            "deploy/engine/Dockerfile",
            "FROM python:3.12.15-slim-bookworm@"
            + "sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70 AS build",
            "FROM python:3.12.15-slim-bookworm AS build",
            {("from-not-digest-pinned", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            "FROM python:3.12.15-slim-bookworm@"
            + "sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70 AS build",
            "FROM ${BASE} AS build",
            {("from-uses-variable", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            "USER 10001:10001\n",
            "",
            {("final-stage-not-nonroot", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            "USER 10001:10001\n",
            "USER root\n",
            {("final-stage-not-nonroot", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            'ENTRYPOINT ["python", "-m", "martes.obs.fdfilter", "--"]',
            'ENTRYPOINT ["python", "-m", "martes.cli"]',
            {("entrypoint-not-filtered", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            "COPY src ./src\n",
            "COPY src ./src\nCOPY tests /opt/tests\n",
            {("engine-copies-tests", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            "COPY src ./src\n",
            "COPY src ./src\nCOPY deploy/.env /app/.env\n",
            {("copies-env-file", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            "COPY src ./src\n",
            "COPY src ./src\nADD https://example.invalid/x.tar /x.tar\n",
            {("add-from-url", "engine"): 1},
        ),
        (
            "deploy/engine/Dockerfile",
            "ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \\\n",
            "ENV MARTES_MP_KEY=literal\nENV PIP_DISABLE_PIP_VERSION_CHECK=1 \\\n",
            {("credential-in-dockerfile", "engine"): 1},
        ),
        (
            "deploy/test-runner/Dockerfile",
            "FROM engine_image AS test-runner",
            "FROM python:3.12.15-slim-bookworm@" + DIGEST + " AS test-runner",
            {("test-runner-not-from-engine", "test-runner"): 1},
        ),
        (
            "deploy/otlp-receiver/Dockerfile",
            "USER 10001:10001\n",
            "",
            {("final-stage-not-nonroot", "otlp-receiver"): 1},
        ),
    ],
)
def test_deploy_dockerfile_planted_violation_is_caught(
    tree: Path, relative: str, old: str, new: str, expected: dict[tuple[str, str], int]
) -> None:
    edit(tree, relative, old, new)
    assert run_static(tree) == {
        ("DS-DOCKERFILE", rule, svc): n for (rule, svc), n in expected.items()
    }


def test_deploy_dockerignore_missing_exclusion_and_leaking_probe(tree: Path) -> None:
    edit(tree, ".dockerignore", "**/*.env\n", "")
    # Two probes get in: tests/prod.env, and (S-50) evals/c26_v1/x.env.
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "missing-exclusion", "test-runner"): 1,
        ("DS-DOCKERIGNORE", "env-path-enters-context", "test-runner"): 2,
    }


def test_deploy_dockerignore_negation_that_reincludes_the_secrets_file(tree: Path) -> None:
    path = tree / ".dockerignore"
    path.write_text(path.read_text(encoding="utf-8") + "!deploy/.env\n", encoding="utf-8")
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "negation-reincludes-secret", "test-runner"): 1,
        ("DS-DOCKERIGNORE", "env-path-enters-context", "test-runner"): 1,
    }


def test_deploy_dockerignore_engine_context_that_admits_tests(tree: Path) -> None:
    edit(tree, "deploy/engine/Dockerfile.dockerignore", "tests\n", "")
    # tests/recordings (a runtime-only path) comes back in with the rest of tests/.
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "tests-enter-engine-context", "engine"): 3,
        ("DS-DOCKERIGNORE", "runtime-only-path-enters-context", "engine"): 1,
    }


def test_deploy_dockerignore_missing_per_dockerfile_file_falls_back_to_the_shared_one(
    tree: Path,
) -> None:
    (tree / "deploy/engine/Dockerfile.dockerignore").unlink()
    # The shared file keeps secrets out but does not exclude tests/, which the engine needs.
    assert run_static(tree) == {("DS-DOCKERIGNORE", "tests-enter-engine-context", "engine"): 3}
    (tree / ".dockerignore").unlink()
    # Now the engine and the test-runner (which never had its own file) have no ignore file.
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "no-dockerignore", "engine"): 1,
        ("DS-DOCKERIGNORE", "no-dockerignore", "test-runner"): 1,
    }


def test_deploy_dockerfile_missing_is_reported(tree: Path) -> None:
    (tree / "deploy/test-runner/Dockerfile").unlink()
    assert run_static(tree) == {("DS-DOCKERFILE", "dockerfile-missing", "test-runner"): 1}


# --------------------------------------------------------------------------------------------
# DS-SECRETS-PATH: a real `git check-ignore` on a throwaway repository.
# --------------------------------------------------------------------------------------------


def _git_repo(path: Path, ignore_text: str) -> Path:
    path.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)  # noqa: S603, S607
    (path / ".gitignore").write_text(ignore_text, encoding="utf-8")
    return path


def test_deploy_secrets_path_must_be_git_ignored(tmp_path: Path) -> None:
    ignored = _git_repo(tmp_path / "ignored", ".env\n.env.*\n*.env\n")
    assert ds.scan_secrets_path(ignored) == []
    open_repo = _git_repo(tmp_path / "open", "__pycache__/\n")
    found = ds.scan_secrets_path(open_repo)
    assert [(f.scan, f.rule, f.count) for f in found] == [
        ("DS-SECRETS-PATH", "secrets-path-not-git-ignored", 1)
    ]
    # check-ignore never opens the file: the answer is the same with no file on disk.
    assert not (ignored / "martes/deploy/.env").exists()


# --------------------------------------------------------------------------------------------
# DS-IMAGE on archives built here (the layout `docker save` writes: manifest.json plus layer tars).
# --------------------------------------------------------------------------------------------


def _layer(files: dict[str, bytes | None], *, compress: bool) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as layer:
        for name, body in files.items():
            if body is None:
                info = tarfile.TarInfo(name)
                info.type = tarfile.DIRTYPE
                layer.addfile(info)
                continue
            info = tarfile.TarInfo(name)
            info.size = len(body)
            layer.addfile(info, io.BytesIO(body))
    data = buffer.getvalue()
    return gzip.compress(data) if compress else data


def make_archive(path: Path, layers: list[dict[str, bytes | None]]) -> Path:
    names: list[str] = []
    with tarfile.open(path, "w") as archive:
        for index, files in enumerate(layers):
            blob = _layer(files, compress=index % 2 == 1)
            name = f"blobs/sha256/layer{index}"
            info = tarfile.TarInfo(name)
            info.size = len(blob)
            archive.addfile(info, io.BytesIO(blob))
            names.append(name)
        manifest = json.dumps([{"Config": "blobs/sha256/config", "Layers": names}]).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        archive.addfile(info, io.BytesIO(manifest))
    return path


PKG = "opt/venv/lib/python3.12/site-packages/martes"
CLEAN_LAYERS: list[dict[str, bytes | None]] = [
    {"etc": None, "etc/os-release": b"x\n", "opt/martes/evals/README.md": b"eval sets\n"},
    {f"{PKG}/__init__.py": b"VERSION = 1\n", f"{PKG}/obs/fdfilter.py": b"def main(): ...\n"},
]


def run_image(
    tmp_path: Path, layers: list[dict[str, bytes | None]], kind: str, **kw: Any
) -> Expected:
    archive = make_archive(tmp_path / "image.tar", layers)
    return {
        (f.scan, f.rule, f.subject): f.count for f in ds.scan_image_archive(archive, kind, **kw)
    }


@pytest.mark.parametrize("kind", ["engine", "test-runner", "otlp-receiver", "other"])
def test_deploy_image_scan_is_silent_on_a_clean_image(tmp_path: Path, kind: str) -> None:
    assert run_image(tmp_path, CLEAN_LAYERS, kind) == {}


def test_deploy_image_planted_env_files_are_counted_by_name_in_every_layer(tmp_path: Path) -> None:
    planted: dict[str, bytes | None] = {
        "app/.env": b"PLACEHOLDER=1\n",
        "app/.env.production": b"PLACEHOLDER=1\n",
        "app/prod.env": b"PLACEHOLDER=1\n",
        "app/.envrc": b"PLACEHOLDER=1\n",
        "app/environment.py": b"x = 1\n",  # not env-style
        "app/.environ": b"x\n",  # not env-style
        "app/denv": b"x\n",  # not env-style
    }
    removed: dict[str, bytes | None] = {"app/.wh..env": b""}  # a later layer deletes app/.env
    for kind in ("engine", "test-runner", "otlp-receiver", "other"):
        got = run_image(tmp_path, [*CLEAN_LAYERS, planted, removed], kind)
        assert got == {("DS-IMAGE", "env-file-in-image", kind): 4}, kind


def test_deploy_image_planted_tests_path_symbol_and_echo_host_in_engine(tmp_path: Path) -> None:
    planted: dict[str, bytes | None] = {
        "opt/martes/tests/test_a.py": b"def test_a(): ...\n",
        "opt/martes/tests/proving/run.py": b"x = 1\n",
        f"{PKG}/transport.py": b"class ServiceOverlay: ...\nHOST = 'httpbin.org'\n",
        f"{PKG}/audit/kinds.py": b"KIND = 'test_tag_created'\n",
    }
    assert run_image(tmp_path, [*CLEAN_LAYERS, planted], "engine") == {
        ("DS-IMAGE", "tests-path-in-engine", "engine"): 2,
        ("DS-IMAGE", "test-only-symbol-in-engine", "engine"): 2,
        ("DS-IMAGE", "echo-host-in-engine", "engine"): 1,
    }
    # The same layers are fine for the test-runner, which is meant to hold tests.
    assert run_image(tmp_path, [*CLEAN_LAYERS, planted], "test-runner") == {}


def test_deploy_image_echo_host_list_is_a_parameter_and_scope_is_martes_owned(
    tmp_path: Path,
) -> None:
    layers: list[dict[str, bytes | None]] = [
        *CLEAN_LAYERS,
        {f"{PKG}/net.py": b"HOST = 'echo.example.invalid'\n"},
        {"usr/lib/thirdparty/doc.txt": b"see httpbin.org and ServiceOverlay\n"},
    ]
    assert run_image(tmp_path, layers, "engine") == {}
    got = run_image(tmp_path, layers, "engine", echo_hosts=["echo.example.invalid"])
    assert got == {("DS-IMAGE", "echo-host-in-engine", "engine"): 1}


def test_deploy_image_unreadable_archive_is_a_finding_not_a_pass(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tar"
    bad.write_bytes(b"not a tar archive")
    found = ds.scan_image_archive(bad, "engine")
    assert [(f.rule, f.count) for f in found] == [("image-archive-unreadable", 1)]
    empty = tmp_path / "empty.tar"
    with tarfile.open(empty, "w"):
        pass
    assert [f.rule for f in ds.scan_image_archive(empty, "engine")] == ["image-archive-unreadable"]


def test_deploy_findings_carry_no_matched_content(tmp_path: Path) -> None:
    marker = "LEAKMARK_4c1e"
    layers: list[dict[str, bytes | None]] = [
        *CLEAN_LAYERS,
        {"app/.env": marker.encode(), f"{PKG}/x.py": f"ServiceOverlay {marker}".encode()},
    ]
    archive = make_archive(tmp_path / "image.tar", layers)
    findings = ds.scan_image_archive(archive, "engine")
    assert findings
    assert marker not in "\n".join(f.line() for f in findings)
    assert {field for field in ds.Finding.__dataclass_fields__} == {
        "scan", "rule", "path", "subject", "count"
    }  # fmt: skip


# --------------------------------------------------------------------------------------------
# S-50 additions: the audit key mount (A10), the non-loopback bind rule (A9, MF-10) and the
# engine-ships-evals rules (A4, NQ-3).
# --------------------------------------------------------------------------------------------

KEY_BIND = (
    "      - type: bind\n"
    "        source: ${MARTES_AUDIT_KEY_FILE:-./secrets/audit.key}\n"
    "        target: /run/secrets/martes_audit_key\n"
    "        bind:\n"
    "          create_host_path: false\n"
)
QDRANT_ENV_ANCHOR = '      QDRANT__TELEMETRY_DISABLED: "true"\n'
QDRANT_COMMAND_ANCHOR = '    user: "10001:10001"\n'


def test_deploy_static_scans_pass_the_shipped_deploy_files() -> None:
    """The shipped tree passes (S-61 judges it; this keeps a later edit from drifting unseen)."""
    martes = HERE.parents[3]
    findings = ds.scan_static(
        martes / "deploy" / "compose.yaml",
        martes / "src" / "martes" / "obs" / "schema" / "log_rotation.json",
        None,
        root=martes,
    )
    assert [f.line() for f in findings] == []


def test_deploy_audit_key_mount_is_allowed_in_the_engine_exactly(tree: Path) -> None:
    assert KEY_BIND in (tree / COMPOSE).read_text(encoding="utf-8")
    assert run_static(tree) == {}
    # Read-only, or a different source or target, is a different tuple and is a finding.
    for old, new in (
        ("target: /run/secrets/martes_audit_key\n", "target: /run/secrets/other\n"),
        ("${MARTES_AUDIT_KEY_FILE:-./secrets/audit.key}", "${MARTES_AUDIT_KEY_FILE:-/etc/key}"),
        (
            "target: /run/secrets/martes_audit_key\n",
            "target: /run/secrets/martes_audit_key\n        read_only: true\n",
        ),
    ):
        edit(tree, COMPOSE, old, new, service="engine")
        assert run_static(tree) == {("DS-COMPOSE", "bind-source-not-allowlisted", "engine"): 1}, old
        shutil.copy(CLEAN / COMPOSE, tree / COMPOSE)


def test_deploy_audit_key_mount_in_any_other_service_is_a_finding(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        "    volumes:\n",
        "    volumes:\n" + KEY_BIND,
        service="qdrant",
    )
    assert run_static(tree) == {("DS-COMPOSE", "bind-source-not-allowlisted", "qdrant"): 1}
    shutil.copy(CLEAN / COMPOSE, tree / COMPOSE)
    edit(
        tree,
        COMPOSE,
        "      - type: volume\n        source: martes-data\n",
        KEY_BIND + "      - type: volume\n        source: martes-data\n",
        service="test-runner",
    )
    assert run_static(tree) == {("DS-COMPOSE", "bind-source-not-allowlisted", "test-runner"): 1}


@pytest.mark.parametrize(
    "line",
    [
        "      QDRANT__SERVICE__HOST: 0.0.0.0\n",
        '      LISTEN_ADDR: "[::]:6333"\n',
        "      SERVICE_BIND: 192.0.2.10:6333\n",
        "      DAEMON_LISTEN: 0.0.0.0:11434\n",
    ],
)
def test_deploy_compose_non_loopback_bind_in_environment_is_caught(tree: Path, line: str) -> None:
    edit(tree, COMPOSE, QDRANT_ENV_ANCHOR, QDRANT_ENV_ANCHOR + line, service="qdrant")
    assert run_static(tree) == {("DS-COMPOSE", "non-loopback-bind", "qdrant"): 1}


@pytest.mark.parametrize(
    "command",
    [
        '["serve", "--host", "0.0.0.0"]',
        '"serve --bind=0.0.0.0:6333"',
        '["serve", "--listen", "192.0.2.10:6333"]',
        '["serve", "--host", "[::]"]',
    ],
)
def test_deploy_compose_non_loopback_bind_in_command_is_caught(tree: Path, command: str) -> None:
    edit(
        tree,
        COMPOSE,
        QDRANT_COMMAND_ANCHOR,
        QDRANT_COMMAND_ANCHOR + f"    command: {command}\n",
        service="qdrant",
    )
    assert run_static(tree) == {("DS-COMPOSE", "non-loopback-bind", "qdrant"): 1}


@pytest.mark.parametrize(
    "variant",
    [
        ("env", "      SERVICE_HOST: 127.0.0.1\n"),
        ("env", '      LISTEN_ADDR: "127.0.0.1:6333"\n'),
        ("env", '      LISTEN_ADDR: "[::1]:6333"\n'),
        ("cmd", '["serve", "--host", "127.0.0.1"]'),
        ("cmd", '["serve", "--host", "[::1]"]'),
        ("cmd", '"serve --bind=127.0.0.1:6333"'),
    ],
)
def test_deploy_compose_loopback_bind_values_are_not_findings(
    tree: Path, variant: tuple[str, str]
) -> None:
    kind, value = variant
    if kind == "env":
        edit(tree, COMPOSE, QDRANT_ENV_ANCHOR, QDRANT_ENV_ANCHOR + value, service="qdrant")
    else:
        edit(
            tree,
            COMPOSE,
            QDRANT_COMMAND_ANCHOR,
            QDRANT_COMMAND_ANCHOR + f"    command: {value}\n",
            service="qdrant",
        )
    assert run_static(tree) == {}


def test_deploy_engine_dockerfile_must_copy_evals(tree: Path) -> None:
    edit(tree, "deploy/engine/Dockerfile", "COPY evals /opt/martes/evals\n", "")
    assert run_static(tree) == {("DS-DOCKERFILE", "engine-does-not-copy-evals", "engine"): 1}
    # A copy out of a build stage named evals is not the context's evals directory.
    edit(
        tree,
        "deploy/engine/Dockerfile",
        "COPY --from=build /opt/venv /opt/venv\n",
        "COPY --from=build /opt/venv /opt/venv\nCOPY --from=build evals /opt/martes/evals\n",
    )
    assert run_static(tree) == {("DS-DOCKERFILE", "engine-does-not-copy-evals", "engine"): 1}


def test_deploy_engine_ignore_file_must_not_exclude_evals(tree: Path) -> None:
    edit(tree, "deploy/engine/Dockerfile.dockerignore", "tests\n", "tests\nevals\n")
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "evals-excluded-from-engine-context", "engine"): 2
    }
    shutil.copy(
        CLEAN / "deploy/engine/Dockerfile.dockerignore",
        tree / "deploy/engine/Dockerfile.dockerignore",
    )
    edit(tree, "deploy/engine/Dockerfile.dockerignore", "tests\n", "tests\nevals/c26_v1\n")
    assert run_static(tree) == {
        ("DS-DOCKERIGNORE", "evals-excluded-from-engine-context", "engine"): 1
    }


@pytest.mark.parametrize(
    "probe",
    ["evals/c26_v1/.env", "evals/c26_v1/x.env", "secrets/audit.key"],
)
def test_deploy_ignore_files_keep_eval_env_files_and_the_audit_key_out(
    tree: Path, probe: str
) -> None:
    assert probe in ds.ENV_PROBE_PATHS
    for relative in (".dockerignore", "deploy/engine/Dockerfile.dockerignore"):
        text = (tree / relative).read_text(encoding="utf-8")
        assert ds.ignore_excludes(ds.parse_dockerignore(text), probe), relative
        for rule in ("**/.env\n", "**/.env.*\n", "**/*.env\n", "**/secrets\n"):
            text = text.replace(rule, "")
        assert not ds.ignore_excludes(ds.parse_dockerignore(text), probe), relative


def test_deploy_image_engine_must_ship_evals_and_other_kinds_need_not(tmp_path: Path) -> None:
    no_evals: list[dict[str, bytes | None]] = [
        {"etc/os-release": b"x\n"},
        {f"{PKG}/__init__.py": b"VERSION = 1\n"},
    ]
    assert run_image(tmp_path, no_evals, "engine") == {
        ("DS-IMAGE", "evals-missing-from-engine", "engine"): 1
    }
    for kind in ("test-runner", "otlp-receiver", "other"):
        assert run_image(tmp_path, no_evals, kind) == {}, kind
    # A later layer that deletes the directory, or empties it with an opaque marker, is the same.
    for marker in ("opt/martes/.wh.evals", "opt/martes/evals/.wh..wh..opq"):
        removed: dict[str, bytes | None] = {marker: b""}
        assert run_image(tmp_path, [*CLEAN_LAYERS, removed], "engine") == {
            ("DS-IMAGE", "evals-missing-from-engine", "engine"): 1
        }, marker
    # Deleting one file inside it does not.
    one_file: dict[str, bytes | None] = {"opt/martes/evals/.wh.README.md": b""}
    assert run_image(tmp_path, [*CLEAN_LAYERS, one_file], "engine") == {}


# --------------------------------------------------------------------------------------------
# The parser lane (S06; design §B.2, §B.7, §B.7.1). Each edit breaks one property of the clean
# tree, so the rule that owns it must fire; the clean tree is silent in the test above.
# --------------------------------------------------------------------------------------------


def test_deploy_compose_parser_must_be_on_no_network(tree: Path) -> None:
    edit(tree, COMPOSE, "    network_mode: none\n", "", service="parser")
    assert run_static(tree) == {("DS-COMPOSE", "parser-network-not-none", "parser"): 1}


def test_deploy_compose_parser_must_not_join_a_network(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        '    user: "10001:10001"\n',
        '    networks:\n      - internal\n    user: "10001:10001"\n',
        service="parser",
    )
    assert run_static(tree) == {("DS-COMPOSE", "parser-networks-present", "parser"): 1}


def test_deploy_compose_parser_mounts_only_its_two_spool_volumes(tree: Path) -> None:
    edit(tree, COMPOSE, "        target: /spool/admit\n", "        target: /spool/in\n",
         service="parser")
    assert run_static(tree) == {("DS-COMPOSE", "parser-volume-not-allowlisted", "parser"): 1}


def test_deploy_compose_parser_dependency_must_be_stated(tree: Path) -> None:
    edit(tree, COMPOSE, "    depends_on:\n      - parser\n", "", service="engine")
    assert run_static(tree) == {("DS-COMPOSE", "parser-dependency-missing", "engine"): 1}


def test_deploy_compose_parser_must_not_be_profile_gated(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        "    network_mode: none\n",
        "    profiles:\n      - proving\n    network_mode: none\n",
        service="parser",
    )
    assert run_static(tree) == {("DS-COMPOSE", "parser-profile-gated", "parser"): 1}


def test_deploy_compose_no_service_mounts_the_eval_tree(tree: Path) -> None:
    edit(
        tree,
        COMPOSE,
        "      - type: volume\n        source: martes-data\n        target: /var/lib/martes\n",
        "      - type: volume\n        source: martes-data\n        target: /var/lib/martes\n"
        "      - type: volume\n        source: evals\n        target: /opt/martes/evals\n",
        service="engine",
    )
    assert run_static(tree) == {("DS-COMPOSE", "eval-tree-mount", "engine"): 1}


def test_deploy_parser_dockerfile_must_own_the_spool_mount_points(tree: Path) -> None:
    edit(
        tree,
        "deploy/parser/Dockerfile",
        " /spool/admit /spool/out",
        "",
    )
    assert run_static(tree) == {
        ("DS-DOCKERFILE", "spool-ownership-missing", "parser"): 1
    }


def test_deploy_parser_dockerfile_must_hash_install_its_dependencies(tree: Path) -> None:
    edit(
        tree,
        "deploy/parser/Dockerfile",
        "RUN pip install --only-binary=:all: --require-hashes --no-deps",
        "RUN pip install --only-binary=:all: --no-deps",
    )
    assert run_static(tree) == {
        ("DS-DOCKERFILE", "parser-deps-not-hash-installed", "parser"): 1
    }


# --------------------------------------------------------------------------------------------
# The parser requirements file (S-14p / S11): every `--hash` line must continue the requirement
# above it, or pip reads it as a standalone option and ignores it.
# --------------------------------------------------------------------------------------------

PARSER_REQUIREMENTS = "deploy/parser/requirements.txt"


def _detached_hash_lines(text: str) -> list[int]:
    """1-based numbers of `--hash=` lines whose preceding non-comment line has no `\\`.

    pip joins a physical line to the next only when it ends with a continuation backslash. A
    `--hash` line that is not joined is read as a bare option with no requirement and pip ignores
    it, so only the first hash of each block is ever enforced.
    """
    lines = text.splitlines()
    detached: list[int] = []
    for number, line in enumerate(lines, 1):
        if not line.strip().startswith("--hash="):
            continue
        previous = number - 2
        while previous >= 0 and (
            not lines[previous].strip() or lines[previous].strip().startswith("#")
        ):
            previous -= 1
        if previous < 0 or not lines[previous].rstrip().endswith("\\"):
            detached.append(number)
    return detached


def test_deploy_parser_requirements_attach_every_hash_to_its_requirement() -> None:
    """The shipped file and its clean-fixture copy must attach every hash (S-14p parser build).

    With only the first hash attached, the arm64 build fetched the manylinux wheel and failed
    `Expected sha256 62f4e616... Got c682ff3c...` because the first `pymupdf==2.2` hash is the
    amd64 wheel; the parser image could not be built.
    """
    martes = HERE.parents[3]
    for path in (martes / PARSER_REQUIREMENTS, CLEAN / PARSER_REQUIREMENTS):
        text = path.read_text(encoding="utf-8")
        assert _detached_hash_lines(text) == [], path
        # A file with no hashes at all would pass the check above vacuously.
        assert "--hash=sha256:" in text, path
