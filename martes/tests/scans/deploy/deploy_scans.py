"""Deploy scans for martes (plan step S-10): compose rules, Dockerfile and ignore-file rules, the
git-ignore check for the secrets file, and the image scan.

Rules come from the design record (K-45, T-7, T-8) and the
security consult (C1 to C8, N-3 falsifier N3-2), not from the current files.

Reporting contract (C5): a finding carries a scan id, a rule id, a path, a subject (a service
name or an image kind, never a value) and a match count. It has no field that could hold matched
content, so a scan cannot leak what it matched. Env-style files and key files are never opened:
the scans list them by path or file name only. Nothing here runs a container, renders an
environment, or calls ``docker compose config`` or ``docker inspect``; the image scan reads the tar
archive that ``docker save`` writes (a client-side export of the image's own layers).

Every scan is pattern-limited: a compose file or Dockerfile shape it does not recognise is reported
(``unparsed-compose``, ``from-uses-variable``), and a service renamed by a site escapes the rules
that are keyed on its name. The scans deliver a verdict instrument; they do not record whether the
real files pass (the verifier does, at S-14v). Run from ``martes/``::

    PYTHONPATH=src uv run python tests/scans/deploy/deploy_scans.py static
    PYTHONPATH=src uv run python tests/scans/deploy/deploy_scans.py image \
        --kind engine --image martes-engine:m0
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from martes.config.credentials import CREDENTIAL_SET
from martes.config.environment import ENDPOINT_VARIABLE, is_refused_variable

# --------------------------------------------------------------------------------------------
# Configuration: every banned name and every allowance lives here, in one place.
# --------------------------------------------------------------------------------------------

SCAN_COMPOSE: Final = "DS-COMPOSE"
SCAN_DOCKERFILE: Final = "DS-DOCKERFILE"
SCAN_DOCKERIGNORE: Final = "DS-DOCKERIGNORE"
SCAN_SECRETS_PATH: Final = "DS-SECRETS-PATH"
SCAN_BUILD_BACKEND: Final = "DS-BUILD-BACKEND"
SCAN_OTLP_CONFIG: Final = "DS-OTLP-CONFIG"
SCAN_IMAGE: Final = "DS-IMAGE"

DEFAULT_COMPOSE: Final = Path("deploy/compose.yaml")
DEFAULT_ROTATION: Final = Path("src/martes/obs/schema/log_rotation.json")
SECRETS_FILE_PATH: Final = "martes/deploy/.env"  # amendment 1 item 1, relative to the repo root

ENGINE: Final = "engine"
PARSER: Final = "parser"
TEST_RUNNER: Final = "test-runner"
OTLP_RECEIVER: Final = "otlp-receiver"
QDRANT: Final = "qdrant"
PROVING_PROFILE: Final = "proving"
INTERNAL_ONLY_SERVICES: Final = frozenset({QDRANT, OTLP_RECEIVER})
PROVING_ONLY_SERVICES: Final = frozenset({OTLP_RECEIVER, TEST_RUNNER})
# The parser is on no network at all (design §B.2); its only channel is the spool file protocol.
NETWORK_NONE_SERVICES: Final = frozenset({PARSER})
SPOOL_ADMIT: Final = "martes-admit"
SPOOL_OUT: Final = "martes-spool"
# Named-volume mounts, exactly (design §B.2, §B.7): service -> {(source, target, read_only)}.
# The parser mounts ONLY its two spool volumes; the read direction is the disclosed residual.
ALLOWED_VOLUMES_BY_SERVICE: Final = {
    PARSER: frozenset(
        {
            (SPOOL_ADMIT, "/spool/admit", True),
            (SPOOL_OUT, "/spool/out", False),
        }
    ),
}
FD_FILTER_MODULE: Final = "martes.obs.fdfilter"
TEST_ONLY_VARIABLE: Final = "MARTES_PROVING_STEP"
RUN_ID_VARIABLE: Final = "MARTES_RUN_ID"  # names the receiver's per-run output directory
SECRETS_FILE_VARIABLE: Final = "MARTES_SECRETS_FILE"
# Service keys that carry no rule of their own and are fine. A key in neither this set nor
# FLAGGED_ELSEWHERE is reported (S28-07): an allow-list, so an unknown key cannot hide.
KNOWN_SERVICE_KEYS: Final = frozenset(
    {
        "image", "build", "env_file", "environment", "volumes", "networks", "user", "read_only",
        "tmpfs", "cap_drop", "security_opt", "mem_limit", "cpus", "pids_limit", "logging",
        "profiles", "entrypoint", "command", "depends_on", "restart", "stop_grace_period",
        "working_dir", "init", "healthcheck", "labels", "pull_policy", "hostname",
        "container_name", "memswap_limit", "shm_size", "deploy",
    }
)  # fmt: skip
FLAGGED_ELSEWHERE: Final = frozenset(
    {
        "ports",
        "network_mode",
        "privileged",
        "cap_add",
        "devices",
        "extends",
        "pid",
        "ipc",
        "uts",
        "userns_mode",
    }
)
# Bind mounts, exactly (V14-03): service -> {(source, target, read_only)}; any other is a finding.
ALLOWED_BINDS: Final = {
    ENGINE: frozenset(
        {
            ("${MARTES_SITE_CONFIG:-./site.toml}", "/etc/martes/site.toml", True),
            # The audit chain key file (A10, NQ-11; S-51): one owner-only host file, outside the
            # data volume, mounted into the engine only and writable (martes writes the key in
            # place on first use). The test-runner and every other service get no such mount.
            (
                "${MARTES_AUDIT_KEY_FILE:-./secrets/audit.key}",
                "/run/secrets/martes_audit_key",
                False,
            ),
        }
    ),
    TEST_RUNNER: frozenset(
        {
            ("../tests/staging", "/opt/martes/tests/staging", False),
            ("../tests/recordings", "/opt/martes/tests/recordings", True),
        }
    ),
}
SECRETS_ENV_FILE_PATH: Final = "${" + "MARTES_SECRETS_FILE" + ":-/dev/null}"
# Top-level sections are default-deny (V14-09): only these keys, and inside them only these names
# with no setting at all (no driver, driver_opts, external, name, ipam ...). `internal` is the one
# network that may, and must, say `internal: true`.
ALLOWED_TOP_LEVEL: Final = frozenset({"name", "services", "networks", "volumes"})
ALLOWED_VOLUMES: Final = frozenset(
    {"martes-data", "martes-admit", "martes-spool", "martes-qdrant", "otlp-received"}
)
ALLOWED_NETWORKS: Final = {"egress": {}, "internal": {"internal": True}}
# The built images. The guarded build entry builds them with `docker build` from martes/;
# compose has no `build:` section, so `run` and `up` can never build or re-tag (find->fix L1,
# defect D4). Service -> (Dockerfile relative to deploy/, named build contexts).
BUILT_IMAGES: Final = {
    "engine": ("engine/Dockerfile", frozenset[str]()),
    "parser": ("parser/Dockerfile", frozenset[str]()),
    # The derived Qdrant image (design §B.9.1): the base is pinned by digest inside its
    # Dockerfile, so the compose `image:` is the local tag and this entry is what admits it.
    "qdrant": ("qdrant/Dockerfile", frozenset[str]()),
    "otlp-receiver": ("otlp-receiver/Dockerfile", frozenset[str]()),
    "test-runner": ("test-runner/Dockerfile", frozenset({"engine_image"})),
}
DATA_VOLUME: Final = "martes-data"  # the engine's data directory (SQLite, audit chain, CAS)
ENGINE_CONTEXT_NAME: Final = "engine_image"  # the test-runner's named build context

# Variables a service may declare in its compose `environment` (name-only or interpolated).
DECLARED_ENVIRONMENT: Final = {
    ENGINE: frozenset({ENDPOINT_VARIABLE}),
    TEST_RUNNER: frozenset({ENDPOINT_VARIABLE, TEST_ONLY_VARIABLE}),
    OTLP_RECEIVER: frozenset({RUN_ID_VARIABLE}),
}
CREDENTIAL_LIKE: Final = re.compile(r"(?:^|_)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)$")

# A9 / MF-10: no service is told to bind a non-loopback address. A listen-style variable (its name
# says host, bind, listen or addr) whose value is a wildcard or any IP literal other than
# loopback, or a ``--host``, ``--bind`` or ``--listen`` flag in ``command``/``entrypoint`` with
# such a value. Pattern-limited: an address spelled in a file the image reads is not seen here
# (the OTLP receiver's own config is DS-OTLP-CONFIG's).
LOOPBACK_HOSTS: Final = frozenset({"127.0.0.1", "::1", "[::1]", "localhost"})
BIND_VARIABLE: Final = re.compile(r"(HOST|BIND|LISTEN|ADDR)", re.IGNORECASE)
IPV4_LITERAL: Final = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WILDCARD_ADDRESS: Final = re.compile(
    r"(?:^|[\s=,/\"'])(?:0\.0\.0\.0|\[?::\]?|\*)(?::\d+)?(?:$|[\s,\"'])"
)
BIND_FLAG: Final = re.compile(r"(?:--(?:host|bind|listen)(?:=|\s+)|-b\s+)(\S+)")

DAEMON_HOME_TERMS: Final = (
    ".ollama", "/usr/share/ollama", "/var/lib/ollama", "ollama/models",
    "library/application support/ollama", "library/logs/ollama", "blobs/sha256-",
)  # fmt: skip
DANGEROUS_MOUNT_TERMS: Final = ("docker.sock",)
BROAD_MOUNT_SOURCES: Final = frozenset({"/", "~", "$home", "${home}", "/users", "/home"})
HOST_NAMESPACE_KEYS: Final = ("pid", "ipc", "uts", "userns_mode")

# `.dockerignore` rules (C5; plan S-10).
REQUIRED_EXCLUSIONS: Final = (".env", ".env.*", "*.env", "secrets", "tests/staging", ".data")
ENV_PROBE_PATHS: Final = (
    "deploy/.env", "deploy/.env.local", "deploy/engine/.env", "src/martes/.env", "tests/prod.env",
    "secrets/key", "tests/staging/capture.json", ".data/state",
    "evals/c26_v1/.env", "evals/c26_v1/x.env", "deploy/secrets/audit.key", "secrets/audit.key",
)  # fmt: skip
# Not build inputs of any image (mounted at run time): committing a recording must not change an
# image's inputs, and staging may hold a real response.
RUNTIME_ONLY_PROBE_PATHS: Final = ("tests/recordings/PT-3/x.json", "tests/staging/S-20/x.json")
TEST_PROBE_PATHS: Final = ("tests/conftest.py", "tests/unit/test_probe.py", "tests/proving/run.py")

# The eval sets ship in the engine image (plan A4, NQ-3, S-51) and the tests do not (SEC-R4-01).
# ``evals/`` is a build input of the engine image (a COPY source and not excluded by its ignore
# file); in the image it lands at ``/opt/martes/evals``.
EVALS_COPY_SOURCE: Final = re.compile(r"^(?:\./)?evals(?:/|$)")
EVALS_PROBE_PATHS: Final = ("evals/README.md", "evals/c26_v1/classifier/members.jsonl")
ENGINE_EVALS_PATH: Final = re.compile(r"(?:^|/)opt/martes/evals(?:/|$)")
# A whiteout that deletes the directory, or makes it opaque (empties it).
ENGINE_EVALS_WHITEOUT: Final = re.compile(
    r"(?:^|/)opt/martes/(?:\.wh\.evals|evals/\.wh\.\.wh\.\.opq)$"
)

# Image scan.
ENV_FILE_NAME: Final = re.compile(r"(?:^|/)(?:\.env(?:\..*|rc)?|[^/]*\.env)$", re.IGNORECASE)
MARTES_OWNED_PATH: Final = re.compile(
    r"(?:^|/)(?:site-packages/martes|opt/martes|etc/martes|home/martes|var/lib/martes)(?:/|$)"
)
TEST_ONLY_SYMBOLS: Final = ("ServiceOverlay", "test_overlay_active", "test_tag_created")
# The candidate echo hosts of S-01 item 5; S-15 pins the real one and passes it with --echo-host.
DEFAULT_ECHO_HOSTS: Final = ("httpbin.org", "postman-echo.com")
MAX_SCANNED_FILE_BYTES: Final = 16 * 1024 * 1024
DIGEST_REF: Final = re.compile(r"@sha256:[0-9a-f]{64}$")

IMAGE_KINDS: Final = ("engine", "test-runner", "otlp-receiver", "other")


@dataclass(frozen=True, order=True)
class Finding:
    """One rule violation. ``path`` and ``subject`` are names, never matched content."""

    scan: str
    rule: str
    path: str
    subject: str
    count: int

    def line(self) -> str:
        return f"{self.scan}\t{self.rule}\t{self.path}\t{self.subject}\t{self.count}"


# --------------------------------------------------------------------------------------------
# A small YAML subset parser (no YAML library is a martes dependency). Anything outside the
# subset raises ``YamlSubsetError``, so the compose scan fails closed instead of guessing.
# --------------------------------------------------------------------------------------------

type Scalar = str | int | float | bool | None
type YamlValue = Scalar | list[YamlValue] | dict[str, YamlValue]


class YamlSubsetError(ValueError):
    """The text uses a YAML construct outside the subset. Carries a reason code and a line only."""

    def __init__(self, reason: str, line: int) -> None:
        super().__init__(f"{reason} at line {line}")
        self.reason = reason
        self.line = line


@dataclass(frozen=True)
class _Line:
    indent: int
    text: str
    no: int


_UNSUPPORTED_START: Final = ("&", "*", "!", "|", ">", "%", "@", "`")
_NUMBER: Final = re.compile(r"[-+]?(?:\d+\.\d*|\.\d+|\d+)")
_PLAIN_KEY: Final = re.compile(r"^([^\s\"'\[\]{}#&*!|>%@`,-][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*))?$")
_QUOTED_KEY: Final = re.compile(r"^(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*')\s*:(?:\s+(.*))?$")


def _strip_comment(raw: str) -> str:
    quote: str | None = None
    previous = " "
    for position, char in enumerate(raw):
        if quote is not None:
            if char == quote and (quote == "'" or previous != "\\"):
                quote = None
        elif char in "\"'" and previous in " [{,:":
            quote = char
        elif char == "#" and previous in " \t":
            return raw[:position]
        previous = char
    return raw


def _lines(text: str) -> list[_Line]:
    out: list[_Line] = []
    for no, raw in enumerate(text.splitlines(), 1):
        leading = raw[: len(raw) - len(raw.lstrip())]
        if "\t" in leading:
            raise YamlSubsetError("tab-indent", no)
        body = _strip_comment(raw).rstrip()
        if not body.strip():
            continue
        if body.strip() in ("---", "...") or body.startswith(("--- ", "... ")):
            if out or body.strip() != "---":
                raise YamlSubsetError("multi-document", no)
            continue
        out.append(_Line(len(body) - len(body.lstrip(" ")), body.strip(), no))
    return out


def _double_quoted(text: str, no: int) -> str:
    """Decode a double-quoted scalar; any escape but ``\\"`` and ``\\\\`` fails closed (S28-07).

    A real YAML loader decodes ``\\x70`` and the like, so a key spelled with one would be a
    different key to the scan than to Compose. Refusing every other escape closes that gap.
    """
    out: list[str] = []
    i = 1
    while i < len(text):
        char = text[i]
        if char == "\\":
            if i + 1 >= len(text) or text[i + 1] not in ('"', "\\"):
                raise YamlSubsetError("unsupported-escape", no)
            out.append(text[i + 1])
            i += 2
            continue
        if char == '"':
            if i != len(text) - 1:
                raise YamlSubsetError("multi-line-or-unterminated-scalar", no)
            return "".join(out)
        out.append(char)
        i += 1
    raise YamlSubsetError("multi-line-or-unterminated-scalar", no)


def _scalar(text: str, no: int) -> Scalar:
    if text[:1] in ('"', "'"):
        quote = text[0]
        if len(text) < 2 or text[-1] != quote:
            raise YamlSubsetError("multi-line-or-unterminated-scalar", no)
        if quote == "'":
            return text[1:-1].replace("''", "'")
        return _double_quoted(text, no)
    if text.startswith(_UNSUPPORTED_START):
        raise YamlSubsetError("unsupported-construct", no)
    if text in ("~", "null", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(_NUMBER, text):
        return float(text) if "." in text else int(text)
    if re.search(r":\s", text) or text.endswith(":"):
        raise YamlSubsetError("nested-mapping-on-one-line", no)
    return text


_FLOW_ITEM: Final = re.compile(
    r"""\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,"'\[\]{}]+?)\s*(?:,|$)"""
)


def _flow_sequence(inner: str, no: int) -> list[YamlValue]:
    items: list[YamlValue] = []
    position = 0
    while position < len(inner):
        matched = _FLOW_ITEM.match(inner, position)
        if matched is None or matched.end() == position:
            raise YamlSubsetError("flow-collection", no)
        items.append(_scalar(matched.group(1).strip(), no))
        position = matched.end()
    return items


def _value(text: str, no: int) -> YamlValue:
    if text[:1] in ("[", "{"):
        if text == "[]":
            return []
        if text == "{}":
            return {}
        if text[0] == "[" and text[-1] == "]":
            return _flow_sequence(text[1:-1], no)
        raise YamlSubsetError("flow-collection", no)
    return _scalar(text, no)


def _split_key(text: str, no: int) -> tuple[str, str | None] | None:
    """``(key, rest)`` if ``text`` starts a mapping entry, else None."""
    matched = _QUOTED_KEY.match(text) or _PLAIN_KEY.match(text)
    if matched is None:
        return None
    key = matched.group(1)
    if key[:1] in ('"', "'"):
        key = str(_scalar(key, no))
    if key == "<<":
        raise YamlSubsetError("merge-key", no)
    return key, matched.group(2)


def _parse_block(lines: list[_Line], i: int, indent: int) -> tuple[YamlValue, int]:
    if lines[i].text == "-" or lines[i].text.startswith("- "):
        return _parse_sequence(lines, i, indent)
    return _parse_mapping(lines, i, indent)


def _parse_sequence(lines: list[_Line], i: int, indent: int) -> tuple[list[YamlValue], int]:
    items: list[YamlValue] = []
    while (
        i < len(lines)
        and lines[i].indent == indent
        and (lines[i].text == "-" or lines[i].text.startswith("- "))
    ):
        line = lines[i]
        rest = line.text[1:].strip()
        if not rest:
            if i + 1 < len(lines) and lines[i + 1].indent > indent:
                value, i = _parse_block(lines, i + 1, lines[i + 1].indent)
            else:
                value, i = None, i + 1
            items.append(value)
            continue
        if _split_key(rest, line.no) is not None:
            column = indent + (len(line.text) - len(rest))
            lines[i] = _Line(column, rest, line.no)
            value, i = _parse_mapping(lines, i, column)
            items.append(value)
            continue
        items.append(_value(rest, line.no))
        i += 1
    return items, i


def _parse_mapping(lines: list[_Line], i: int, indent: int) -> tuple[dict[str, YamlValue], int]:
    mapping: dict[str, YamlValue] = {}
    while i < len(lines) and lines[i].indent == indent:
        line = lines[i]
        if line.text == "-" or line.text.startswith("- "):
            break
        split = _split_key(line.text, line.no)
        if split is None:
            raise YamlSubsetError("not-a-mapping-entry", line.no)
        key, rest = split
        if key in mapping:
            raise YamlSubsetError("duplicate-key", line.no)
        if rest is None or not rest.strip():
            following = lines[i + 1] if i + 1 < len(lines) else None
            if following is not None and following.indent > indent:
                mapping[key], i = _parse_block(lines, i + 1, following.indent)
            elif (
                following is not None
                and following.indent == indent
                and (following.text == "-" or following.text.startswith("- "))
            ):
                mapping[key], i = _parse_sequence(lines, i + 1, indent)
            else:
                mapping[key], i = None, i + 1
            continue
        mapping[key] = _value(rest.strip(), line.no)
        i += 1
    return mapping, i


def parse_yaml_subset(text: str) -> dict[str, YamlValue]:
    """Parse ``text`` (a mapping at top level) or raise ``YamlSubsetError``."""
    lines = _lines(text)
    if not lines:
        return {}
    value, end = _parse_block(lines, 0, lines[0].indent)
    if end != len(lines) or not isinstance(value, dict):
        raise YamlSubsetError("trailing-or-non-mapping-content", lines[min(end, len(lines) - 1)].no)
    return value


# --------------------------------------------------------------------------------------------
# Small helpers.
# --------------------------------------------------------------------------------------------


def _dict(value: object) -> dict[str, YamlValue]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[YamlValue]:
    return value if isinstance(value, list) else []


def _text(value: object) -> str:
    return value if isinstance(value, str) else ("" if value is None else str(value))


def _size_bytes(value: object) -> int | None:
    matched = re.fullmatch(r"(\d+)\s*([kKmMgG]?)[bB]?", _text(value).strip())
    if matched is None:
        return None
    unit = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[matched.group(2).lower()]
    return int(matched.group(1)) * unit


def _positive_number(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return value > 0
    size = _size_bytes(value)
    return size is not None and size > 0


def _read_only_mount(item: YamlValue) -> bool:
    """True if a volume entry (map or ``src:dst:mode`` string) is mounted read-only."""
    if isinstance(item, dict):
        return item.get("read_only") is True
    modes = _text(item).split(":")[2:]
    return any("ro" in mode.split(",") for mode in modes)


def _mount_parts(item: YamlValue) -> tuple[str, str, bool]:
    """``(source, target, read_only)`` of a volume entry in map or ``src:dst[:mode]`` form."""
    if isinstance(item, dict):
        return (_text(item.get("source")), _text(item.get("target")), item.get("read_only") is True)
    parts = _text(item).split(":")
    target = parts[1] if len(parts) > 1 else ""
    return parts[0], target, _read_only_mount(item)


def _is_bind(item: YamlValue) -> bool:
    """A bind mount: a ``type: bind`` map, or a string whose source is a path, not a volume name."""
    if isinstance(item, dict):
        return _text(item.get("type")) == "bind" or (
            "type" not in item and _text(item.get("source")).startswith((".", "/", "~", "$"))
        )
    source = _text(item).split(":")[0]
    return source.startswith((".", "/", "~", "$")) or "/" in source


def _bind_key(item: YamlValue) -> tuple[str, str, bool]:
    return _mount_parts(item)


def _touches_evals(pair: tuple[str, str, bool]) -> bool:
    """True if a mount's source or target has ``evals`` as a whole path component."""
    return any("evals" in value.split("/") for value in pair[:2])


def _depends_on(service: Mapping[str, YamlValue]) -> frozenset[str]:
    """The service names ``depends_on`` names, from the list or mapping form."""
    raw = service.get("depends_on")
    if isinstance(raw, dict):
        return frozenset(_text(name) for name in raw)
    return frozenset(_text(name) for name in _list(raw))


def _is_root_user(user: str) -> bool:
    """True unless ``user`` is ``uid[:gid]`` with a non-zero integer uid and a non-zero gid."""
    uid, _, gid = user.strip().partition(":")
    if not re.fullmatch(r"\d+", uid) or int(uid) == 0:
        return True
    return bool(gid) and (not re.fullmatch(r"\d+", gid) or int(gid) == 0)


def _credential_like(name: str) -> bool:
    upper = name.upper()
    return upper in CREDENTIAL_SET or CREDENTIAL_LIKE.search(upper) is not None


def _environment(service: Mapping[str, YamlValue]) -> list[tuple[str, Scalar]]:
    """``(name, value)`` pairs of a service's ``environment``, from the map or the list form."""
    raw = service.get("environment")
    pairs: list[tuple[str, Scalar]] = []
    if isinstance(raw, dict):
        for name, value in raw.items():
            pairs.append((name, value if not isinstance(value, list | dict) else ""))
    elif isinstance(raw, list):
        for item in raw:
            name, separator, value = _text(item).partition("=")
            pairs.append((name, value if separator else None))
    return pairs


def _literal_value(value: Scalar) -> bool:
    return value is not None and _text(value) != "" and not _text(value).startswith("${")


def _loopback_host(host: str) -> bool:
    host = host.strip().strip("\"'")
    if host in LOOPBACK_HOSTS:
        return True
    return any(host.startswith(prefix + ":") for prefix in ("127.0.0.1", "[::1]", "localhost"))


def _non_loopback_value(value: str) -> bool:
    """True if a listen-address value names a wildcard or any non-loopback IP literal."""
    if WILDCARD_ADDRESS.search(value):
        return True
    return any(not _loopback_host(match) for match in IPV4_LITERAL.findall(value))


def _command_text(service: Mapping[str, YamlValue]) -> str:
    words: list[str] = []
    for key in ("command", "entrypoint"):
        raw = service.get(key)
        if isinstance(raw, list):
            words.extend(_text(w) for w in raw)
        elif raw is not None:
            words.append(_text(raw))
    return " ".join(words)


def _binds_non_loopback(service: Mapping[str, YamlValue]) -> bool:
    """A9: does the service's environment or command tell it to listen beyond loopback?"""
    if any(
        BIND_VARIABLE.search(variable) is not None and _non_loopback_value(_text(value))
        for variable, value in _environment(service)
    ):
        return True
    return any(not _loopback_host(value) for value in BIND_FLAG.findall(_command_text(service)))


# --------------------------------------------------------------------------------------------
# DS-COMPOSE: the compose rules (K-45; F-37 static half; SEC-R4-09; log rotation; C5; C7; N-3).
# --------------------------------------------------------------------------------------------


def _rotation_caps(rotation_path: Path | None) -> dict[str, tuple[int, int]]:
    if rotation_path is None or not rotation_path.is_file():
        return {}
    data = json.loads(rotation_path.read_text(encoding="utf-8"))
    caps: dict[str, tuple[int, int]] = {}
    for entry in data.get("compose_services", []):
        caps[str(entry["service"])] = (int(entry["max_size_bytes"]), int(entry["max_file"]))
    return caps


def _service_findings(
    name: str, service: Mapping[str, YamlValue], path: str, caps: Mapping[str, tuple[int, int]]
) -> Iterator[Finding]:
    def found(rule: str, count: int = 1) -> Finding:
        return Finding(SCAN_COMPOSE, rule, path, name, count)

    ports = service.get("ports")
    if "ports" in service:
        yield found("ports-present", len(ports) if isinstance(ports, list) and ports else 1)
    if _text(service.get("network_mode")).strip().lower() == "host":
        yield found("host-network")
    if _binds_non_loopback(service):
        yield found("non-loopback-bind")
    if "ollama" in name.lower() or "ollama" in _text(service.get("image")).lower():
        yield found("ollama-service")
    privileged = (
        service.get("privileged") is True
        or "cap_add" in service
        or "devices" in service
        or any(_text(service.get(key)).strip().lower() == "host" for key in HOST_NAMESPACE_KEYS)
        or any("unconfined" in _text(opt).lower() for opt in _list(service.get("security_opt")))
    )
    if privileged:
        yield found("privileged-setting")
    if "extends" in service:
        yield found("extends-present")

    mounts = [
        _text(_dict(item).get("source")) if isinstance(item, dict) else _text(item).split(":")[0]
        for item in _list(service.get("volumes"))
    ]
    daemon_home = [m for m in mounts if any(term in m.lower() for term in DAEMON_HOME_TERMS)]
    if daemon_home:
        yield found("daemon-home-mount", len(daemon_home))
    dangerous = [m for m in mounts if any(term in m.lower() for term in DANGEROUS_MOUNT_TERMS)]
    if dangerous:
        yield found("docker-socket-mount", len(dangerous))
    broad = [m for m in mounts if m.strip().lower() in BROAD_MOUNT_SOURCES]
    if broad:
        yield found("broad-host-mount", len(broad))

    # No service mounts the eval tree (G1 D1, design §B.10): the parser reads one PDF and the
    # engine ships its evals inside the image, so a mount of an `evals` path is never legitimate.
    mount_pairs = [_mount_parts(item) for item in _list(service.get("volumes"))]
    eval_mounts = [pair for pair in mount_pairs if _touches_evals(pair)]
    if eval_mounts:
        yield found("eval-tree-mount", len(eval_mounts))

    # The parser's named volumes, exactly (design §B.2, §B.7): only the two spool volumes, with
    # spool/admit read-only and spool/out writable. The engine's spool mounts are not constrained
    # here; the data-volume rule below still keeps martes-data off the parser.
    allowed_volumes = ALLOWED_VOLUMES_BY_SERVICE.get(name)
    if allowed_volumes is not None:
        named = [item for item in _list(service.get("volumes")) if not _is_bind(item)]
        outside_named = [item for item in named if _mount_parts(item) not in allowed_volumes]
        if outside_named:
            yield found("parser-volume-not-allowlisted", len(outside_named))

    if name in NETWORK_NONE_SERVICES:
        if _text(service.get("network_mode")).strip().lower() != "none":
            yield found("parser-network-not-none")
        if "networks" in service:
            yield found("parser-networks-present")
    if name == PARSER and _list(service.get("profiles")):
        yield found("parser-profile-gated")

    binds = [item for item in _list(service.get("volumes")) if _is_bind(item)]
    allowed = ALLOWED_BINDS.get(name, frozenset())
    outside = [b for b in binds if _bind_key(b) not in allowed]
    if outside:
        yield found("bind-source-not-allowlisted", len(outside))
    unknown = [k for k in service if k not in KNOWN_SERVICE_KEYS and k not in FLAGGED_ELSEWHERE]
    if unknown:
        yield found("unknown-service-key", len(unknown))

    data_mounts = [
        item
        for item in _list(service.get("volumes"))
        if (
            _text(_dict(item).get("source"))
            if isinstance(item, dict)
            else _text(item).split(":")[0]
        )
        == DATA_VOLUME
    ]
    if data_mounts and name not in (ENGINE, TEST_RUNNER):
        yield found("data-volume-mounted-outside-engine-and-test-runner", len(data_mounts))
    if name == TEST_RUNNER:
        writable = [m for m in data_mounts if not _read_only_mount(m)]
        if writable:
            yield found("data-volume-writable-in-test-runner", len(writable))

    build = service.get("build")
    if "build" in service:
        yield found("build-section-present")  # `run` and `up` would build it (D4)
    raw_contexts = _dict(build).get("additional_contexts")
    context_sources = (
        [_text(c).partition("=")[2] for c in raw_contexts]  # the list form: name=source
        if isinstance(raw_contexts, list)
        else [_text(c) for c in _dict(raw_contexts).values()]
    )
    service_sourced = [c for c in context_sources if c.strip().startswith("service:")]
    if service_sourced:
        yield found("build-context-service-source", len(service_sourced))
    if name in BUILT_IMAGES:
        if not _text(service.get("image")):
            yield found("built-service-without-image")
        if _text(service.get("pull_policy")) != "never":
            yield found("built-image-pull-policy-not-never")

    image = _text(service.get("image"))
    if (
        image
        and "build" not in service
        and name not in BUILT_IMAGES
        and not DIGEST_REF.search(image)
    ):
        yield found("image-not-digest-pinned")

    if _is_root_user(_text(service.get("user"))):
        yield found("runs-as-root")
    if service.get("read_only") is not True:
        yield found("root-fs-writable")
    if "ALL" not in [_text(c).upper() for c in _list(service.get("cap_drop"))]:
        yield found("cap-drop-all-missing")
    options = [_text(o).replace("=", ":").lower() for o in _list(service.get("security_opt"))]
    if "no-new-privileges:true" not in options:
        yield found("no-new-privileges-missing")

    limits = _dict(_dict(_dict(service.get("deploy")).get("resources")).get("limits"))
    if not _positive_number(service.get("mem_limit")) and not _positive_number(
        limits.get("memory")
    ):
        yield found("memory-limit-missing")
    if not _positive_number(service.get("cpus")) and not _positive_number(limits.get("cpus")):
        yield found("cpu-limit-missing")
    if not _positive_number(service.get("pids_limit")) and not _positive_number(limits.get("pids")):
        yield found("pids-limit-missing")

    logging = _dict(service.get("logging"))
    log_options = _dict(logging.get("options"))
    if _text(logging.get("driver")) != "json-file":
        yield found("log-driver-not-json-file")
    size = _size_bytes(log_options.get("max-size"))
    files = log_options.get("max-file")
    file_count = int(files) if isinstance(files, int | str) and _text(files).isdigit() else None
    if size is None or file_count is None:
        yield found("log-rotation-missing")
    elif name in caps and (size > caps[name][0] or file_count > caps[name][1]):
        yield found("log-cap-exceeds-data")

    if name != ENGINE and "env_file" in service:
        yield found("env-file-outside-engine")
    if name == ENGINE:
        env_files = _list(service.get("env_file"))
        entry = _dict(env_files[0]) if len(env_files) == 1 else {}
        if "env_file" in service and not (
            _text(entry.get("path")) == SECRETS_ENV_FILE_PATH and entry.get("required") is False
        ):
            yield found("env-file-not-optional-secrets-path")

    declared = DECLARED_ENVIRONMENT.get(name)
    for variable, value in _environment(service):
        if is_refused_variable(variable):
            yield found("environment-refused-variable")
        if variable == TEST_ONLY_VARIABLE and name != TEST_RUNNER:
            yield found("proving-variable-outside-test-runner")
        if _credential_like(variable) and _literal_value(value):
            yield found("credential-literal")
        if name == TEST_RUNNER and variable in CREDENTIAL_SET:
            yield found("credential-in-test-runner")
        if declared is not None and variable not in declared and variable not in CREDENTIAL_SET:
            yield found("environment-not-declared")

    if name == OTLP_RECEIVER:
        run_id = dict(_environment(service)).get(RUN_ID_VARIABLE)
        if run_id is None or not _text(run_id).startswith("${MARTES_RUN_ID:-"):
            yield found("otlp-receiver-run-id-not-defaulted")  # an unset id must not mean ""

    profiles = [_text(p) for p in _list(service.get("profiles"))]
    if name in PROVING_ONLY_SERVICES and PROVING_PROFILE not in profiles:
        yield found("proving-profile-missing")
    if name in (ENGINE, QDRANT) and PROVING_PROFILE in profiles:
        yield found("proving-profile-on-core-service")

    networks = service.get("networks")
    attached = set(networks) if isinstance(networks, dict) else {_text(n) for n in _list(networks)}
    if not attached and name not in NETWORK_NONE_SERVICES:
        yield found("networks-undeclared")
    elif name in INTERNAL_ONLY_SERVICES and attached != {"internal"}:
        yield found("not-internal-only")
    elif not attached <= {"egress", "internal"}:
        yield found("unknown-network")

    if name in (ENGINE, TEST_RUNNER) and "entrypoint" in service:
        entrypoint = service["entrypoint"]
        words = entrypoint if isinstance(entrypoint, list) else [entrypoint]
        if FD_FILTER_MODULE not in " ".join(_text(w) for w in words):
            yield found("entrypoint-not-filtered")


def scan_compose(
    compose_path: Path, rotation_path: Path | None = None, *, display: str | None = None
) -> list[Finding]:
    """DS-COMPOSE over one compose file."""
    path = display or compose_path.as_posix()
    try:
        document = parse_yaml_subset(compose_path.read_text(encoding="utf-8"))
    except YamlSubsetError:
        return [Finding(SCAN_COMPOSE, "unparsed-compose", path, "", 1)]
    except OSError:
        return [Finding(SCAN_COMPOSE, "compose-unreadable", path, "", 1)]
    findings: list[Finding] = []
    services = _dict(document.get("services"))
    if not services:
        findings.append(Finding(SCAN_COMPOSE, "no-services", path, "", 1))
    if "include" in document:
        findings.append(Finding(SCAN_COMPOSE, "include-present", path, "", 1))
    caps = _rotation_caps(rotation_path)
    for name, raw in services.items():
        findings.extend(_service_findings(name, _dict(raw), path, caps))
    # The engine starts the parser on every `run`/`up` (design §B.7.1). A parser that exists but
    # is not depended on is the round-3 defect: the first M3 ingest would time out at 320 s.
    if PARSER in services and PARSER not in _depends_on(_dict(services.get(ENGINE))):
        findings.append(Finding(SCAN_COMPOSE, "parser-dependency-missing", path, ENGINE, 1))
    internal = _dict(_dict(document.get("networks")).get("internal"))
    if services and internal.get("internal") is not True:
        findings.append(Finding(SCAN_COMPOSE, "internal-network-not-internal", path, "", 1))
    findings.extend(_top_level_findings(document, path))
    return findings


def _top_level_findings(document: Mapping[str, YamlValue], path: str) -> Iterator[Finding]:
    """Default-deny over the sections outside ``services`` (V14-09)."""

    def found(rule: str, subject: str, count: int = 1) -> Finding:
        return Finding(SCAN_COMPOSE, rule, path, subject, count)

    unknown = [key for key in document if key not in ALLOWED_TOP_LEVEL and key != "include"]
    if unknown:
        # configs, secrets, models, x- extension fields and anything the scan does not know.
        yield found("unknown-top-level-key", "", len(unknown))
    volumes = document.get("volumes")
    if volumes is not None and not isinstance(volumes, dict):
        yield found("volume-section-not-a-mapping", "")
    for name, spec in _dict(volumes).items():
        if name not in ALLOWED_VOLUMES:
            yield found("volume-not-allowlisted", name)
        elif spec not in (None, {}):
            yield found("volume-override", name)  # driver, driver_opts, external, name, labels
    networks = document.get("networks")
    if networks is not None and not isinstance(networks, dict):
        yield found("network-section-not-a-mapping", "")
    for name, spec in _dict(networks).items():
        if name not in ALLOWED_NETWORKS:
            yield found("network-not-allowlisted", name)
        elif (spec or {}) != ALLOWED_NETWORKS[name]:
            if name == "internal" and _dict(spec).get("internal") is not True:
                continue  # reported above as internal-network-not-internal
            yield found("network-override", name)


# --------------------------------------------------------------------------------------------
# DS-DOCKERFILE and DS-DOCKERIGNORE: what the compose build blocks point at.
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class BuildTarget:
    service: str
    context: Path
    dockerfile: Path
    named_contexts: frozenset[str]


def _context_names(raw: object) -> frozenset[str]:
    """Names of ``additional_contexts``, in either the mapping or the ``name=source`` list form."""
    if isinstance(raw, list):
        return frozenset(_text(c).partition("=")[0].strip() for c in raw)
    return frozenset(_dict(raw))


def build_targets(compose_path: Path) -> list[BuildTarget]:
    """Where each locally built image is built from, resolved to files.

    A service's own ``build:`` block wins (it is reported as a finding elsewhere); otherwise the
    recipe in ``BUILT_IMAGES`` applies. The build context is ``martes/``, the parent of ``deploy/``.
    """
    document = parse_yaml_subset(compose_path.read_text(encoding="utf-8"))
    targets: list[BuildTarget] = []
    for name, raw in _dict(document.get("services")).items():
        build = _dict(raw).get("build")
        if build is None and name in BUILT_IMAGES:
            relative, named = BUILT_IMAGES[name]
            targets.append(
                BuildTarget(
                    name,
                    compose_path.parent.parent.resolve(),
                    (compose_path.parent / relative).resolve(),
                    named,
                )
            )
        elif build is not None:
            spec = _dict(build)
            context = (
                compose_path.parent
                / (_text(build) if isinstance(build, str) else _text(spec.get("context", ".")))
            ).resolve()
            dockerfile = context / _text(spec.get("dockerfile") or "Dockerfile")
            targets.append(
                BuildTarget(
                    name, context, dockerfile, _context_names(spec.get("additional_contexts"))
                )
            )
    return targets


def _instructions(text: str) -> Iterator[tuple[str, str]]:
    pending = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not pending and (not stripped or stripped.startswith("#")):
            continue
        if stripped.startswith("#"):
            continue
        pending += (" " if pending else "") + stripped.rstrip("\\").strip()
        if stripped.endswith("\\"):
            continue
        word, _, rest = pending.partition(" ")
        yield word.upper(), rest.strip()
        pending = ""


def scan_dockerfile(target: BuildTarget, root: Path) -> list[Finding]:
    """DS-DOCKERFILE over one Dockerfile."""
    path = _relative(target.dockerfile, root)
    name = target.service
    if not target.dockerfile.is_file():
        return [Finding(SCAN_DOCKERFILE, "dockerfile-missing", path, name, 1)]
    findings: list[Finding] = []

    def found(rule: str, count: int = 1) -> None:
        findings.append(Finding(SCAN_DOCKERFILE, rule, path, name, count))

    stages: set[str] = set()
    last_from = ""
    last_from_is_stage = False
    final_user = ""
    final_entrypoint = ""
    unpinned = 0
    variable_from = 0
    copies_tests = 0
    copies_evals = 0
    copies_env = 0
    adds_url = 0
    credential_defaults = 0
    runs: list[str] = []
    for word, rest in _instructions(target.dockerfile.read_text(encoding="utf-8")):
        if word == "RUN":
            runs.append(rest)
        if word == "FROM":
            parts = [p for p in rest.split() if not p.startswith("--")]
            image = parts[0] if parts else ""
            known = image in stages or image in target.named_contexts or image == "scratch"
            if "$" in image:
                variable_from += 1
            elif not known and not DIGEST_REF.search(image):
                unpinned += 1
            if len(parts) >= 3 and parts[1].upper() == "AS":
                stages.add(parts[2])
            last_from, last_from_is_stage = image, image in stages
            final_user = ""
            final_entrypoint = ""
        elif word == "USER":
            final_user = rest.strip()
        elif word == "ENTRYPOINT":
            final_entrypoint = rest
        elif word in ("COPY", "ADD"):
            sources = [p for p in rest.split() if not p.startswith("--")][:-1]
            if word == "ADD" and any(re.match(r"(?:https?|git)://|git@", s) for s in sources):
                adds_url += 1
            copies_env += sum(1 for s in sources if ENV_FILE_NAME.search(s))
            if any(re.search(r"(?:^|/)tests(?:/|$)", s) for s in sources):
                copies_tests += 1
            if (
                word == "COPY"
                and "--from=" not in rest
                and any(EVALS_COPY_SOURCE.match(s) for s in sources)
            ):
                copies_evals += 1
        elif word in ("ARG", "ENV"):
            for token in rest.split():
                variable, separator, value = token.partition("=")
                if separator and value and _credential_like(variable):
                    credential_defaults += 1
    if unpinned:
        found("from-not-digest-pinned", unpinned)
    if variable_from:
        found("from-uses-variable", variable_from)
    if adds_url:
        found("add-from-url", adds_url)
    if copies_env:
        found("copies-env-file", copies_env)
    if credential_defaults:
        found("credential-in-dockerfile", credential_defaults)
    if _is_root_user(final_user):
        found("final-stage-not-nonroot")
    if name == ENGINE:
        commands = [c for r in runs for c in re.split(r"&&|;|\|\|", r)]
        if not any(
            "build-requirements.txt" in c and "--require-hashes" in c and "pip install" in c
            for c in commands
        ):
            found("build-backend-not-hash-installed")
        if any(_builds_project_isolated(c) for c in commands):
            found("build-isolation-not-disabled")
        if copies_tests:
            found("engine-copies-tests", copies_tests)
        if not copies_evals:
            found("engine-does-not-copy-evals")
        if FD_FILTER_MODULE not in final_entrypoint:
            found("entrypoint-not-filtered")
    if name == TEST_RUNNER:
        if not last_from_is_stage and last_from != ENGINE_CONTEXT_NAME:
            found("test-runner-not-from-engine")
        if final_entrypoint and FD_FILTER_MODULE not in final_entrypoint:
            found("entrypoint-not-filtered")
    if name in (ENGINE, PARSER):
        # Both images pre-create and own the spool mount points (design §B.7), so a fresh named
        # volume copies up as uid 10001. A root-owned mount fails this rule before the image is
        # ever built.
        if not any(
            "install -d" in run and "/spool/admit" in run and "/spool/out" in run for run in runs
        ):
            found("spool-ownership-missing")
    if name == PARSER:
        if not any(
            "requirements.txt" in run and "--require-hashes" in run and "pip install" in run
            for run in runs
        ):
            found("parser-deps-not-hash-installed")
    return findings


def _builds_project_isolated(run: str) -> bool:
    """True if a RUN builds the project with pip or uv and does not turn build isolation off."""
    if "--no-build-isolation" in run:
        return False
    return bool(
        re.search(r"pip wheel|uv build|pip install (?:[^-\s][^\s]*\s)*\.", run)
        or ("uv sync" in run and "--no-install-project" not in run and "--only-group" not in run)
    )


def _compile_ignore_pattern(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[" and "]" in pattern[i:]:
            close = pattern.index("]", i)
            out.append(pattern[i : close + 1])
            i = close
        elif char == "\\" and i + 1 < len(pattern):
            i += 1
            out.append(re.escape(pattern[i]))
        else:
            out.append(re.escape(char))
        i += 1
    return re.compile("".join(out))


def parse_dockerignore(text: str) -> list[tuple[bool, str]]:
    """``(negated, normalised pattern)`` per rule line, in order."""
    rules: list[tuple[bool, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pattern = line[1:].strip() if negated else line
        pattern = pattern.lstrip("/").removeprefix("./").rstrip("/")
        if pattern:
            rules.append((negated, pattern))
    return rules


def ignore_excludes(rules: Sequence[tuple[bool, str]], relative_path: str) -> bool:
    """Docker's last-match-wins rule: is ``relative_path`` kept out of the build context?"""
    parts = relative_path.split("/")
    prefixes = ["/".join(parts[: n + 1]) for n in range(len(parts))]
    excluded = False
    for negated, pattern in rules:
        compiled = _compile_ignore_pattern(pattern)
        if any(compiled.fullmatch(prefix) for prefix in prefixes):
            excluded = not negated
    return excluded


def _normalised(pattern: str) -> str:
    return pattern.removeprefix("**/").rstrip("/")


def effective_ignore_file(target: BuildTarget) -> Path | None:
    """BuildKit uses ``<Dockerfile>.dockerignore`` instead of ``<context>/.dockerignore``."""
    own = target.dockerfile.with_name(target.dockerfile.name + ".dockerignore")
    if own.is_file():
        return own
    shared = target.context / ".dockerignore"
    return shared if shared.is_file() else None


def scan_dockerignore(target: BuildTarget, root: Path) -> list[Finding]:
    """DS-DOCKERIGNORE over the ignore file that governs one build."""
    name = target.service
    ignore = effective_ignore_file(target)
    if ignore is None:
        return [
            Finding(SCAN_DOCKERIGNORE, "no-dockerignore", _relative(target.context, root), name, 1)
        ]
    path = _relative(ignore, root)
    rules = parse_dockerignore(ignore.read_text(encoding="utf-8"))
    findings: list[Finding] = []
    listed = {_normalised(p) for negated, p in rules if not negated}
    missing = [entry for entry in REQUIRED_EXCLUSIONS if entry not in listed]
    if missing:
        findings.append(Finding(SCAN_DOCKERIGNORE, "missing-exclusion", path, name, len(missing)))
    reincluded = [
        p
        for negated, p in rules
        if negated and (ENV_FILE_NAME.search(p) or _normalised(p).split("/")[0] == "secrets")
    ]
    if reincluded:
        findings.append(
            Finding(SCAN_DOCKERIGNORE, "negation-reincludes-secret", path, name, len(reincluded))
        )
    entering = [p for p in ENV_PROBE_PATHS if not ignore_excludes(rules, p)]
    if entering:
        findings.append(
            Finding(SCAN_DOCKERIGNORE, "env-path-enters-context", path, name, len(entering))
        )
    runtime_only = [p for p in RUNTIME_ONLY_PROBE_PATHS if not ignore_excludes(rules, p)]
    if runtime_only:
        findings.append(
            Finding(
                SCAN_DOCKERIGNORE, "runtime-only-path-enters-context", path, name, len(runtime_only)
            )
        )
    if name == ENGINE:
        tests_in = [p for p in TEST_PROBE_PATHS if not ignore_excludes(rules, p)]
        if tests_in:
            findings.append(
                Finding(SCAN_DOCKERIGNORE, "tests-enter-engine-context", path, name, len(tests_in))
            )
        evals_out = [p for p in EVALS_PROBE_PATHS if ignore_excludes(rules, p)]
        if evals_out:
            findings.append(
                Finding(SCAN_DOCKERIGNORE, "evals-excluded-from-engine-context", path, name,
                        len(evals_out))
            )  # fmt: skip
    return findings


# --------------------------------------------------------------------------------------------
# DS-BUILD-BACKEND (S28-03): [build-system] requires is pinned and in the hashed file.
# --------------------------------------------------------------------------------------------

_PINNED: Final = re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]*)==([^\s;,=]+)")


def _normalised_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _hashed_entries(text: str) -> dict[str, tuple[str, bool]]:
    """``name -> (version, has a sha256 hash)`` per pinned entry of a requirements file."""
    entries: dict[str, tuple[str, bool]] = {}
    joined = re.sub(r"\\\s*\n", " ", text)
    for raw in joined.splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        pinned = _PINNED.match(line)
        if pinned is not None:
            entries[_normalised_name(pinned.group(1))] = (
                pinned.group(2),
                bool(re.search(r"--hash=sha256:[0-9a-f]{64}", line)),
            )
    return entries


def scan_build_backend(base: Path) -> list[Finding]:
    """DS-BUILD-BACKEND for the project at ``base`` (the ``martes/`` directory)."""
    pyproject = base / "pyproject.toml"
    hashed = base / "deploy/engine/build-requirements.txt"
    path = "pyproject.toml"
    try:
        requires = tomllib.loads(pyproject.read_text(encoding="utf-8"))["build-system"]["requires"]
    except (OSError, KeyError, tomllib.TOMLDecodeError):
        return [Finding(SCAN_BUILD_BACKEND, "build-system-unreadable", path, "", 1)]
    findings: list[Finding] = []
    pins: dict[str, str] = {}
    unpinned = 0
    for requirement in requires:
        pinned = _PINNED.fullmatch(str(requirement).strip())
        if pinned is None:
            unpinned += 1
        else:
            pins[_normalised_name(pinned.group(1))] = pinned.group(2)
    if unpinned:
        findings.append(Finding(SCAN_BUILD_BACKEND, "build-requires-unpinned", path, "", unpinned))
    try:
        entries = _hashed_entries(hashed.read_text(encoding="utf-8"))
    except OSError:
        entries = {}
        findings.append(Finding(SCAN_BUILD_BACKEND, "build-requirements-missing", path, "", 1))
    else:
        unhashed = sum(1 for _, has_hash in entries.values() if not has_hash)
        if unhashed or not entries:
            findings.append(
                Finding(
                    SCAN_BUILD_BACKEND,
                    "build-requirements-entry-without-hash",
                    "deploy/engine/build-requirements.txt",
                    "",
                    unhashed or 1,
                )
            )
    absent = [n for n, v in pins.items() if n not in entries or entries[n][0] != v]
    if absent and entries:
        findings.append(
            Finding(SCAN_BUILD_BACKEND, "build-requires-not-in-hashed-file", path, "", len(absent))
        )
    return findings


# --------------------------------------------------------------------------------------------
# DS-OTLP-CONFIG (S28-04, C7): the receiver keeps spans and log records in separate files and
# prints nothing.
# --------------------------------------------------------------------------------------------


def scan_otlp_config(config_path: Path, display: str) -> list[Finding]:
    try:
        document = parse_yaml_subset(config_path.read_text(encoding="utf-8"))
    except YamlSubsetError:
        return [Finding(SCAN_OTLP_CONFIG, "otlp-config-unparsed", display, "", 1)]
    except OSError:
        return [Finding(SCAN_OTLP_CONFIG, "otlp-config-missing", display, "", 1)]

    def found(rule: str, count: int = 1) -> Finding:
        return Finding(SCAN_OTLP_CONFIG, rule, display, "", count)

    findings: list[Finding] = []
    exporters = _dict(document.get("exporters"))
    foreign = [n for n in exporters if n.split("/")[0] != "file"]
    if foreign:
        findings.append(found("non-file-exporter", len(foreign)))
    pipelines = _dict(_dict(document.get("service")).get("pipelines"))
    paths: dict[str, set[str]] = {}
    for signal in ("traces", "logs"):
        wired = [_text(e) for e in _list(_dict(pipelines.get(signal)).get("exporters"))]
        if not wired:
            findings.append(found(f"{signal}-pipeline-missing"))
        paths[signal] = {_text(_dict(exporters.get(e)).get("path")) for e in wired}
    if paths["traces"] & paths["logs"]:
        findings.append(found("logs-share-file-with-traces"))
    run_dir = "/data/${env:" + RUN_ID_VARIABLE + "}/"
    file_exporters = [e for e in exporters if e.split("/")[0] == "file"]
    unscoped = [
        e
        for e in file_exporters
        if not _text(_dict(exporters[e]).get("path")).startswith(run_dir)
        or "/" in _text(_dict(exporters[e]).get("path"))[len(run_dir) :]
    ]
    if unscoped:
        findings.append(found("otlp-output-not-per-run", len(unscoped)))
    no_mkdir = [
        e for e in file_exporters if _dict(exporters[e]).get("create_directory") is not True
    ]
    if no_mkdir:
        findings.append(found("otlp-run-directory-not-created", len(no_mkdir)))
    telemetry_level = _text(
        _dict(_dict(_dict(document.get("service")).get("telemetry")).get("logs")).get("level")
    )
    if telemetry_level not in ("warn", "error"):
        findings.append(found("collector-log-level-too-verbose"))
    return findings


# --------------------------------------------------------------------------------------------
# DS-SECRETS-PATH: `git check-ignore` on the secrets file (amendment 1 item 3). The file is never
# opened: check-ignore only evaluates the path against the ignore rules.
# --------------------------------------------------------------------------------------------


def scan_secrets_path(repo_root: Path, secrets_path: str = SECRETS_FILE_PATH) -> list[Finding]:
    try:
        result = subprocess.run(  # noqa: S603 (fixed argv; the path is only matched, never read)
            ["git", "check-ignore", "-q", secrets_path],  # noqa: S607
            cwd=repo_root,
            capture_output=True,
            check=False,
        )
    except OSError:
        return [Finding(SCAN_SECRETS_PATH, "git-unavailable", secrets_path, "", 1)]
    if result.returncode == 0:
        return []
    return [Finding(SCAN_SECRETS_PATH, "secrets-path-not-git-ignored", secrets_path, "", 1)]


# --------------------------------------------------------------------------------------------
# DS-IMAGE: the image scan over a `docker save` archive. It reads every layer, deleted files
# included (a file removed by a later layer is still in the image's bytes), and reports names and
# counts only.
# --------------------------------------------------------------------------------------------


class ImageArchiveError(ValueError):
    """The archive is not a readable docker image archive."""


def _layer_blobs(archive: tarfile.TarFile) -> list[str]:
    handle = archive.extractfile("manifest.json")
    if handle is None:
        raise ImageArchiveError("manifest-missing")
    manifest = json.loads(handle.read())
    if not manifest or "Layers" not in manifest[0]:
        raise ImageArchiveError("manifest-without-layers")
    return list(dict.fromkeys(manifest[0]["Layers"]))  # a repeated empty layer counts once


def _open_layer(archive: tarfile.TarFile, name: str) -> tarfile.TarFile:
    handle = archive.extractfile(name)
    if handle is None:
        raise ImageArchiveError("layer-missing")
    data = handle.read()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return tarfile.open(fileobj=io.BytesIO(data))


@dataclass
class _ImageCounts:
    env_files: int = 0
    evals_paths: int = 0
    evals_removed: int = 0
    tests_paths: int = 0
    symbol_files: int = 0
    echo_files: int = 0


def _count_member(
    counts: _ImageCounts,
    layer: tarfile.TarFile,
    member: tarfile.TarInfo,
    kind: str,
    needles: Sequence[bytes],
    hosts: Sequence[bytes],
) -> None:
    name = member.name.removeprefix("./")
    if name.rsplit("/", 1)[-1].startswith(".wh."):
        # A deletion marker; the deleted file was counted in its own layer. A marker that deletes
        # the eval directory (or empties it) means the engine image no longer ships it.
        if kind == "engine" and ENGINE_EVALS_WHITEOUT.fullmatch(name):
            counts.evals_removed += 1
        return
    if ENV_FILE_NAME.search(name) and not member.isdir():
        counts.env_files += 1
    if kind != "engine":
        return
    if ENGINE_EVALS_PATH.match(name):
        counts.evals_paths += 1
    if re.search(r"(?:^|/)martes/tests(?:/|$)", name):
        counts.tests_paths += 1
    if member.isfile() and member.size <= MAX_SCANNED_FILE_BYTES and MARTES_OWNED_PATH.search(name):
        handle = layer.extractfile(member)
        body = handle.read() if handle is not None else b""
        counts.symbol_files += any(n in body for n in needles)
        counts.echo_files += any(h in body for h in hosts)


def scan_image_archive(
    archive_path: Path,
    kind: str,
    *,
    echo_hosts: Sequence[str] = DEFAULT_ECHO_HOSTS,
    display: str | None = None,
) -> list[Finding]:
    """DS-IMAGE over one archive. ``kind`` is one of ``IMAGE_KINDS``."""
    path = display or archive_path.name
    counts = _ImageCounts()
    needles = [s.encode() for s in TEST_ONLY_SYMBOLS]
    hosts = [h.encode() for h in echo_hosts]
    try:
        with tarfile.open(archive_path) as archive:
            for blob in _layer_blobs(archive):
                with _open_layer(archive, blob) as layer:
                    for member in layer:
                        _count_member(counts, layer, member, kind, needles, hosts)
    except (tarfile.TarError, OSError, KeyError, json.JSONDecodeError, ImageArchiveError):
        return [Finding(SCAN_IMAGE, "image-archive-unreadable", path, kind, 1)]
    evals_missing = int(kind == "engine" and (counts.evals_paths == 0 or counts.evals_removed > 0))
    rules = (
        ("env-file-in-image", counts.env_files),
        ("evals-missing-from-engine", evals_missing),
        ("tests-path-in-engine", counts.tests_paths),
        ("test-only-symbol-in-engine", counts.symbol_files),
        ("echo-host-in-engine", counts.echo_files),
    )
    return [Finding(SCAN_IMAGE, rule, path, kind, count) for rule, count in rules if count]


def save_and_scan_image(image: str, kind: str, echo_hosts: Sequence[str]) -> list[Finding]:
    """``docker save`` the image to a temporary archive (no container is started) and scan it."""
    with tempfile.TemporaryDirectory(prefix="martes-image-scan-") as scratch:
        archive = Path(scratch) / "image.tar"
        saved = subprocess.run(  # noqa: S603 (fixed argv; an image reference, no shell)
            ["docker", "save", image, "-o", str(archive)],  # noqa: S607
            capture_output=True,
            check=False,
        )
        if saved.returncode != 0:
            return [Finding(SCAN_IMAGE, "image-save-failed", image, kind, 1)]
        return scan_image_archive(archive, kind, echo_hosts=echo_hosts, display=image)


# --------------------------------------------------------------------------------------------
# The static scan (everything that reads files) and the command line.
# --------------------------------------------------------------------------------------------


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def scan_static(
    compose_path: Path,
    rotation_path: Path | None,
    repo_root: Path | None,
    *,
    root: Path | None = None,
) -> list[Finding]:
    """Compose rules, the Dockerfiles and ignore files they point at, and the secrets path."""
    base = root or compose_path.parent.parent
    findings = scan_compose(compose_path, rotation_path, display=_relative(compose_path, base))
    if any(f.rule in ("unparsed-compose", "compose-unreadable") for f in findings):
        return sorted(findings)
    for target in build_targets(compose_path):
        findings.extend(scan_dockerfile(target, base))
        findings.extend(scan_dockerignore(target, base))
    findings.extend(scan_build_backend(base))
    if any(t.service == OTLP_RECEIVER for t in build_targets(compose_path)):
        config = compose_path.parent / "otlp-receiver" / "config.yaml"
        findings.extend(scan_otlp_config(config, _relative(config, base)))
    if repo_root is not None:
        findings.extend(scan_secrets_path(repo_root))
    return sorted(findings)


def _print(findings: Sequence[Finding], scanned: str) -> int:
    for finding in findings:
        print(finding.line())
    print(f"{scanned}: {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="martes deploy scans (plan S-10)")
    commands = parser.add_subparsers(dest="command", required=True)
    static = commands.add_parser(
        "static", help="compose, Dockerfile, ignore-file and secrets-path rules"
    )
    static.add_argument("--compose", type=Path, default=DEFAULT_COMPOSE)
    static.add_argument("--rotation", type=Path, default=DEFAULT_ROTATION)
    static.add_argument("--repo-root", type=Path, default=Path("..").resolve())
    image = commands.add_parser(
        "image", help="image scan over a built image or a docker save archive"
    )
    image.add_argument("--kind", choices=IMAGE_KINDS, required=True)
    source = image.add_mutually_exclusive_group(required=True)
    source.add_argument("--image", help="image reference; `docker save` writes a temporary archive")
    source.add_argument("--archive", type=Path, help="an existing docker save archive")
    image.add_argument("--echo-host", action="append", dest="echo_hosts", default=None)
    args = parser.parse_args(argv)
    if args.command == "static":
        return _print(scan_static(args.compose, args.rotation, args.repo_root), "static")
    hosts = tuple(args.echo_hosts) if args.echo_hosts else DEFAULT_ECHO_HOSTS
    if args.image:
        return _print(save_and_scan_image(args.image, args.kind, hosts), args.image)
    return _print(scan_image_archive(args.archive, args.kind, echo_hosts=hosts), args.archive.name)


if __name__ == "__main__":
    sys.exit(main())
