"""Product-code scans for martes.

Static scans over ``martes/src/martes/`` (plus, for the TLS rule, ``martes/tests/``) and a
``git log --all`` check for DoD 0. Rules come from the blessed design (K-03, K-19, K-31, K-47,
P-1 to P-3, N3-5, and the v7 test-kind fence), not from the current tree.

Reporting contract (C5): a finding carries a scan id, a rule id, a path and a match count. It has
no field that could hold matched content, so a scan cannot leak what it matched. Env-style files
and key files are never opened: they are listed by path only.

Every scan is pattern-limited (K-19: "unscanned shapes pass"). The scans deliver a verdict
instrument; they do not record whether the product tree passes. Run from ``martes/``::

    PYTHONPATH=src uv run python tests/scans/code/product_scans.py
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import math
import re
import shutil
import subprocess
import sys
import tokenize
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

# --------------------------------------------------------------------------------------------
# Configuration: every allowance and every banned name lives here, in one place.
# --------------------------------------------------------------------------------------------

TEXT_SUFFIXES = frozenset(
    {
        ".py", ".json", ".jsonld", ".toml", ".yaml", ".yml", ".md", ".txt", ".cfg", ".ini",
        ".j2", ".jinja", ".html", ".sql", ".ttl", ".rq", ".csv", ".sh", ".rst", ".tmpl",
    }
)  # fmt: skip
SKIP_DIRS = frozenset(
    {"__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".git", ".venv", ".hg"}
)
_KEY_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".asc", ".gpg")
_KEY_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
_KEY_NAMES = frozenset({".netrc", ".pgpass", "credentials", "credentials.json", "secrets.json"})

# K-03 (C-04 is the only HTTP path): module -> packages (first segment under martes/) allowed.
HTTP_CLIENT_MODULES: dict[str, frozenset[str]] = {
    name: frozenset({"egress"})
    for name in (
        "httpx", "httpx2", "requests", "urllib.request", "urllib3", "http.client", "aiohttp",
        "httplib2", "pycurl", "treq", "websockets", "websocket", "socket", "ssl", "grpc",
        "ftplib", "smtplib", "telnetlib", "paramiko", "xmlrpc.client", "ssh2", "asyncssh",
    )
}  # fmt: skip
# Declared exceptions (K-03): the Qdrant client lives in C-13 only; the Logfire exporter's own
# stack is reached through the SDK, so only its OTLP exporter modules are fenced to C-23.
SCOPED_MODULES: dict[str, frozenset[str]] = {
    "qdrant_client": frozenset({"vector"}),
    "opentelemetry.exporter": frozenset({"obs"}),
    "openai": frozenset({"llm"}),
}
NETWORK_SERVER_MODULES = (
    "http.server", "socketserver", "wsgiref", "uvicorn", "flask", "fastapi", "starlette",
    "gradio", "chainlit", "xmlrpc.server", "aiohttp.web",
)  # fmt: skip
PROVIDER_SDK_MODULES = (
    "ollama", "anthropic", "litellm", "cohere", "mistralai", "google.generativeai",
    "google.genai", "boto3", "huggingface_hub", "langchain", "llama_index",
)  # fmt: skip
SOCKET_CALL_NAMES = frozenset(
    {
        "create_connection", "open_connection", "open_unix_connection", "start_server",
        "getaddrinfo", "gethostbyname", "create_datagram_endpoint", "sock_connect",
    }
)  # fmt: skip
PROVIDER_CONSTRUCTORS = frozenset(
    {"OpenAIProvider", "OllamaProvider", "AsyncOpenAI", "OpenAI", "AsyncAzureOpenAI", "AzureOpenAI"}
)
PROVIDER_CLIENT_KWARGS = frozenset({"http_client", "openai_client"})
SUBPROCESS_CALLS = frozenset(
    {
        "run", "Popen", "call", "check_output", "check_call", "create_subprocess_exec",
        "create_subprocess_shell", "system", "popen",
    }
)  # fmt: skip
SUBPROCESS_NET_TOOLS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "ssh",
        "scp",
        "sftp",
        "ftp",
        "telnet",
        "ollama",
        "docker",
    }
)
DAEMON_FILE_TERMS = (
    ".ollama", "/usr/share/ollama", "ollama/models", "library/logs/ollama",
    "library/application support/ollama", "blobs/sha256-",
)  # fmt: skip

# K-31 (C-23 owns logging, tracing and the standard streams).
OBS_PACKAGES = frozenset({"obs"})
LOGGING_MODULES = (
    "logging", "structlog", "loguru", "logfire", "opentelemetry", "sentry_sdk", "ddtrace",
    "rich", "faulthandler",
)  # fmt: skip
LOGGING_CONFIG_NAMES = frozenset(
    {
        "basicConfig", "dictConfig", "fileConfig", "addHandler", "captureWarnings",
        "set_tracer_provider", "set_meter_provider", "set_event_logger_provider",
        "StreamHandler", "FileHandler", "RotatingFileHandler", "TimedRotatingFileHandler",
        "set_exception_handler",
    }
)  # fmt: skip
STREAM_ATTRS = frozenset({"stdout", "stderr", "__stdout__", "__stderr__"})
FD_CALLS = frozenset({"dup", "dup2", "fdopen"})
PRINTLIKE_CALLS = frozenset(
    {"print_exc", "print_exception", "print_stack", "pprint", "echo", "secho"}
)
EXCEPTHOOK_ATTRS = frozenset({"excepthook", "__excepthook__", "unraisablehook"})

# K-47 (StructuredInputPass construction sites).
SIP_CLASS = "StructuredInputPass"
PASS_ALLOWED_PACKAGES = frozenset({"ingest", "doctor"})
# The doctor command's frozen-plan location: exactly this file, not the rest of ``cli/``.
PASS_ALLOWED_PATHS = frozenset({"src/martes/cli/doctor.py"})

# Mocks, fakes, test switches.
MOCK_MODULES = (
    "unittest.mock", "mock", "pytest_mock", "respx", "responses", "httpretty", "requests_mock",
    "pytest_httpx", "aioresponses", "vcr", "vcrpy", "betamax", "pytest_recording",
    "pydantic_ai.models.test", "pydantic_ai.models.function", "faker", "hypothesis",
    "pytest", "_pytest", "conftest",
)  # fmt: skip
MOCK_NAMES = frozenset(
    {
        "MagicMock", "AsyncMock", "Mock", "NonCallableMock", "NonCallableMagicMock",
        "PropertyMock", "TestModel", "FunctionModel", "MockTransport", "create_autospec",
    }
)  # fmt: skip
FAKE_DEF_RE = re.compile(
    r"^(Fake|Stub|Dummy|Mock|Canned)([A-Z0-9_]|$)|^(fake|stub|dummy|mock|canned)_"
)
TEST_SWITCH_RE = re.compile(
    r"^(PYTEST_CURRENT_TEST|TESTING|MARTES_(TEST|TESTING|FAKE|MOCK|STUB|REPLAY|OFFLINE|BYPASS"
    r"|SKIP|NO_GATE|UNSAFE)(_[A-Z0-9_]*)?)$"
)
TEST_SWITCH_MODULE_NAMES = frozenset({"pytest", "unittest", "_pytest"})

# Placeholder logic.
PLACEHOLDER_STRING_RE = re.compile(
    r"^\W*(todo|tbd|stub|stubbed|placeholder|not implemented|lorem ipsum|dummy|fake|mock)\W*$",
    re.IGNORECASE,
)
PLACEHOLDER_COMMENT_RE = re.compile(r"#\s*(TODO|FIXME|XXX|STUB|PLACEHOLDER|HACK)\b")

# Replay and P-1 to P-3.
REPLAY_NAME_RE = re.compile(
    r"Replay(Transport|Client|Handler|Provider|Model|Session|Store|Cassette)|"
    r"replay_(transport|client|handler|provider|model|session|mode|from|recording)|"
    r"recording_(replay|player)",
    re.IGNORECASE,
)
REPLAY_PATH_SEGMENTS = frozenset({"replay", "recordings", "cassettes"})
TESTS_MODULES = ("martes.tests", "tests")
TESTS_PATH_RE = re.compile(
    r"(^|[\\/])martes[\\/]tests([\\/]|$)|(^|[\\/])tests[\\/](recordings|proving|capture|admin|scans|unit|selftest)\b"
)
PATH_CALL_NAMES = frozenset(
    {
        "join", "joinpath", "Path", "PurePath", "PurePosixPath", "open", "listdir", "scandir",
        "glob", "rglob", "iterdir", "walk", "exists", "is_dir", "is_file", "read_text",
        "read_bytes",
    }
)  # fmt: skip
TESTS_PATH_PARTS = frozenset({"tests", "recordings"})
DB_ID_RE = re.compile(r"^db:[^\s{}]*\d[^\s{}]*$")
UNSAFE_DESERIALISER_MODULES = (
    "pickle",
    "cPickle",
    "marshal",
    "shelve",
    "dill",
    "cloudpickle",
    "jsonpickle",
)
DESERIALISE_CALLS = frozenset(
    {
        "model_validate_json",
        "model_validate",
        "parse_raw",
        "parse_obj",
        "from_json",
        "from_dict",
        "loads",
    }
)
STORED_SOURCE_NAMES = frozenset(
    {
        "read_bytes", "read_text", "get_bytes", "load_bytes", "fetch_bytes", "open", "blob",
        "stored", "cached", "cas", "store", "spool", "recording", "recordings",
    }
)  # fmt: skip

# Credentials and canaries (K-19).
CREDENTIAL_TEXT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key-block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("provider-token", re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{20,}")),
    ("provider-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("provider-token", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("provider-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("provider-token", re.compile(r"\bpylf_v\d_[a-z]{2}_[A-Za-z0-9]{20,}")),
    ("provider-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("provider-token", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    (
        "provider-token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ),
    ("bearer-literal", re.compile(r"\b[Bb]earer\s+[A-Za-z0-9._~+/=-]{24,}")),
)
CANARY_RE = re.compile(r"CANARY-[A-Za-z0-9_-]{16,}")
# The shipped request-text fixture (design: canary.request_text) may hold a request-text canary.
CANARY_EXEMPT_PREFIXES = ("fixtures/canary/",)
CREDENTIAL_NAME_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|passw(or)?d|bearer|authorization|credential)"
)
ENV_STYLE_VALUE_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")

# N3-5 (TLS verification).
TLS_CONFIG_SUFFIXES = frozenset({".toml", ".yaml", ".yml", ".json", ".ini", ".cfg"})
TLS_CONFIG_RE = re.compile(
    r"(?i)\b(verify|verify_ssl|ssl_verify|tls_verify|check_hostname)[\"']?\s*[:=]\s*[\"']?(false|0|no)\b"
    r"|insecure_skip_verify"
)
TLS_UNSAFE_NAMES = frozenset(
    {"CERT_NONE", "_create_unverified_context", "InsecureRequestWarning", "disable_warnings"}
)

# v7 test-kind fence.
# The one list of test-only audit kinds. The self-test fails if ``martes/tests`` registers a kind
# that is not named here, so a further kind cannot be added without fencing it.
TEST_KINDS = (
    "test_tag_created",
    "test_tag_repointed",
    "test_tag_deleted",
    "test_tag_orphan_deleted",
    "test_overlay_active",
)
AUDIT_PACKAGES = frozenset({"audit"})
HOOK_NAME_RE = re.compile(
    r"(?i)kind_?extension|extension_?hook|extend_?(audit_?)?kinds?|register_?(audit_?)?kinds?"
    r"|kind_?registry|add_?(audit_?)?kind"
)
HOOK_DISCOVERY_RE = re.compile(r"(?i)(kind|extension)")
HOOK_DISCOVERY_VERB_RE = re.compile(r"(?i)(extend|extension|register|hook|add)")

# OTel log-record export path (the change record): nothing emits OTel log records.
LOG_RECORD_PROCESSORS = "log_record_processors"
OTEL_LOGS_MODULES = (
    "opentelemetry._logs",
    "opentelemetry.sdk._logs",
    "opentelemetry._events",
    "opentelemetry.sdk._events",
)
OTEL_LOGS_NAMES = frozenset(
    {
        "LoggerProvider",
        "LoggingHandler",
        "LogRecordProcessor",
        "BatchLogRecordProcessor",
        "SimpleLogRecordProcessor",
        "LogExporter",
        "OTLPLogExporter",
        "ConsoleLogExporter",
        "get_logger_provider",
        "set_logger_provider",
        "EventLogger",
        "EventLoggerProvider",
        "get_event_logger",
        "get_event_logger_provider",
        "set_event_logger_provider",
    }
)
INSTRUMENT_PRINT = "instrument_print"

# S-26 / E-2: the only product route to a ``degraded`` doctor verdict is ``info_probe_degraded``.
DEGRADED_CLASSIFIER = "info_probe_degraded"
DEGRADED_DEFINING_PATH = "src/martes/egress/services.py"  # the definition and OptimadeClient.probe
DEGRADED_REEXPORT_PATH = "src/martes/egress/__init__.py"  # re-export only; no call
DEGRADED_CALLER_PATH = "src/martes/cli/doctor.py"  # the one product caller
DEGRADED_FIELD = "degraded"
DEGRADED_PROBE_METHOD = "probe"
# R13-2 / the change record: ``probe()`` and ``.degraded`` belong to these two files only.
DEGRADED_FIELD_PATHS = frozenset({DEGRADED_CALLER_PATH, DEGRADED_DEFINING_PATH})
# The one admitted source module for each file that may import the classifier by name.
DEGRADED_IMPORT_SOURCES: dict[str, frozenset[str]] = {
    DEGRADED_CALLER_PATH: frozenset({"martes.egress", "martes.egress.services"}),
    DEGRADED_REEXPORT_PATH: frozenset({".services", "martes.egress.services"}),
}
DEGRADED_CALL_CONTEXTS: dict[str, tuple[str, ...]] = {
    DEGRADED_DEFINING_PATH: ("OptimadeClient", "probe"),
    DEGRADED_CALLER_PATH: ("_optimade_failure",),
    DEGRADED_REEXPORT_PATH: (),
}

# S-50 / FU-M0-22 (labelled pattern-dependent), re-pointed (the change record): the ``daemon``
# zone's transport and the daemon client's private HTTP client belong to ``llm/``. ``egress/``
# defines ``DaemonZone`` and ``pin_daemon_endpoint`` (the defining files are exempt, like
# ``StructuredInputPass`` in CS-PASS) and re-exports them; no other module may reference either,
# and nothing outside ``llm/`` reads the client's private ``_http`` (the attribute or the string).
# The change record adds the seam's own boundary (the design record: "the systemone client
# lives wholly inside the adapter boundary -- no other module speaks this route"): outside
# ``llm/``, neither the ``SYSTEMONE_PATH`` symbol (import, alias or local definition) nor
# the ``/v1/systemone``
# literal (non-docstring) may appear. The route lives in one constant (``llm/roles.py``) and one
# data file (``egress/policy/daemon_binding.json``); data files are never AST-scanned, so the
# binding is an allowance by shape and the self-test pins it (see the shipped-tree tests).
DAEMON_ZONE_NAMES = frozenset({"DaemonZone", "pin_daemon_endpoint"})
DAEMON_ZONE_PACKAGES = frozenset({"llm"})
DAEMON_REEXPORT_PATHS = frozenset({"src/martes/egress/__init__.py"})  # imports and __all__ only
DAEMON_PRIVATE_CLIENT_ATTRS = frozenset({"_http"})
SYSTEMONE_PATH_NAME = "SYSTEMONE_PATH"  # noqa: S105 - an exported constant name, not a secret
SYSTEMONE_ROUTE = "/v1/systemone"  # noqa: S105 - a route path, not a secret

# S-50 / S-40 (labelled pattern-dependent): ``GatePassIssuer(`` only under ``policy/`` (C-02),
# ``GatePass(`` only in ``llm/gate.py`` (the issuer's own mint). The private mints are never
# imported or read across modules. The change record: the sealed ``ClassifierReply`` joined the
# gate machinery -- ``GatePassIssuer.issue`` takes it as the evidence a real call ran, through
# its own ``reply_minted`` seal -- so its mint function belongs to ``llm/`` too: outside ``llm/``,
# ``mint_reply`` is neither imported, nor aliased and called, nor named by a string constant.
# The name sets span every designed pass kind and every issuer (S85; 8e §9; S88 adds the document
# kind). A limb that matched only one class name would miss a renamed pass; a limb that matched
# only the call literal would miss `type(...)(…)` and `getattr(module, "RenderIssuer")`.
# `RenderIssuer(` and `DocumentIssuer(` are pinned to `policy/` (the same construction-site
# discipline as `GatePassIssuer(`), and `RenderPass(`/`DocumentPass(` to `llm/gate.py` (the same as
# `GatePass(`).
GATE_ISSUER_CLASSES = frozenset({"GatePassIssuer", "RenderIssuer", "DocumentIssuer"})
GATE_PASS_CLASSES = frozenset({"GatePass", "RenderPass", "DocumentPass"})
GATE_LOOKUP_NAMES = GATE_ISSUER_CLASSES | GATE_PASS_CLASSES
GATE_ISSUER_PACKAGES = frozenset({"policy"})
GATE_PASS_PATH = "src/martes/llm/gate.py"  # noqa: S105 - a path, not a secret
GATE_MINT_NAMES = frozenset({"_MINT", "_MINTED", "_RENDER_MINTED", "_DOCUMENT_MINTED"})
REPLY_MINT_FUNCTION = "mint_reply"
REPLY_MINT_PACKAGES = frozenset({"llm"})
INDIRECT_CONSTRUCTION_CALLS = frozenset(
    {
        "partial", "partialmethod", "__new__", "model_construct", "model_copy", "copy",
        "deepcopy", "replace", "type", "getattr", "setattr", "vars", "create_instance",
    }
)  # fmt: skip

# the design record (2) and design T-4 (K-53): the classifier request carries
# ``{model, state, questions, keep_alive}`` and **never** the retired request surfaces
# ``images``, ``options``, ``stream``, ``format`` or ``think``. ``images`` is not merely unused
# but unaddressable: nowhere in the product tree may the identifier or the literal appear
# (the design record, rule 2). The other four are ordinary English words that occur
# legitimately elsewhere (the snapshot ``format``, the CLI's ``options``, the fd-filter's
# streams, the registry validator's JSON-schema ``format``), so their limb is scoped to the two
# daemon-facing packages ``llm/`` and ``egress/`` -- the only packages that can send a request
# body to the daemon -- and to the shapes a request key takes: a string constant (a dict key or
# a JSON field) and a call's keyword argument. Identifier uses are deliberately not scanned for
# those four: the tree's built-in ``format(...)`` call and the fd-filter's stream parameters
# would fire. The limbs are pattern-limited (K-19); the body's exact key set is pinned by the
# closed-key test on all four body sites (F-33c), which this scan complements, not replaces.
IMAGES_SURFACE = "images"  # noqa: S105 - a word, not a secret
RETIRED_REQUEST_KEYS = frozenset({"options", "format", "think", "stream"})
RETIRED_REQUEST_PACKAGES = frozenset({"llm", "egress"})

# S-50 / C-16 purity: ``martes/src/martes/rank/`` does no I/O, reads no clock, draws no random
# number and keeps no mutable state. The unit test in ``tests/unit/rank`` holds the same rule
# from inside; this is the scan's own copy (a scan must not depend on a unit test staying put).
RANK_PACKAGES = frozenset({"rank"})
RANK_BANNED_MODULES = frozenset(
    {
        "os", "sys", "io", "time", "datetime", "random", "secrets", "uuid", "pathlib", "shutil",
        "tempfile", "glob", "socket", "ssl", "subprocess", "threading", "multiprocessing",
        "asyncio", "sqlite3", "logging", "urllib", "http", "httpx", "httpx2", "requests",
        "json5", "importlib", "builtins", "ctypes", "pickle", "shelve", "signal",
    }
)  # fmt: skip
RANK_BANNED_MARTES = (
    "martes.state", "martes.obs", "martes.egress", "martes.evidence", "martes.llm",
    "martes.audit", "martes.config", "martes.policy", "martes.orchestrate", "martes.cli",
)  # fmt: skip
RANK_BANNED_CALLS = frozenset(
    {"open", "print", "input", "exec", "eval", "compile", "__import__", "getattr", "setattr"}
)

# A private default callback that discards its arguments is not a placeholder (S-50 ruling,
# recorded in the S-50 summary): the name starts ``_no_``/``_noop``, the body is the one statement
# ``return None``, and every parameter is underscore-prefixed. A public function, a function that
# names a parameter it does not use, or any other single-statement body still fires.
NOOP_CALLBACK_NAME_RE = re.compile(r"^_no_[a-z_]+$|^_noop$")

# DoD 0.
EXPECTED_IGNORED = (
    ".env", "martes/deploy/.env", "service.env", ".claude/run-config/write_grants.json",
)  # fmt: skip
RUN_CONFIG_PREFIX = ".claude/run-config"
# One path committed in 1d79c67 (a self-test fixture whose name contained ".env."; its content is a
# placeholder marker, never a secret). History is not rewritten, so the path stays in
# ``git log --all`` for good; the fixture is deleted and now generated at test time. The allowance
# is this exact path bound to the one blob id committed in 1d79c67 (plus its deletion in
# e2b195e): any other blob at that path, in any commit, still fires (S28-08).
HISTORICAL_FIXTURE_BLOBS = {
    "martes/tests/scans/selftest/code/fixtures/CS-CRED/violation/martes/src/martes/config/"
    "service.env.fx": "309e6a969205563285c176514e9a633978bd1214",
}
ZERO_BLOB = "0" * 40

# ---- M3 graph rules (design §B.5.1, §B.5.3, §B.6.1, §B.7.3, §B.10; the change record §1) -----
# The one module that opens an Oxigraph store: the only writer (design §B.6.1).
GRAPH_STORE_MODULE = "src/martes/graph/store.py"
# ``query_template``/``apply_template`` are the only text entry points; the store builds one
# update text itself, from an IRI it validated first (O-SEC3-3).
QUERY_METHODS = frozenset({"query", "update"})
# The eval root is opened by the eval package's own reader and by nothing else (O-SEC2-7).
EVAL_ROOT_READERS = frozenset({"src/martes/eval/sets.py"})
OPENER_CALLS = frozenset({"open", "Path", "read_text", "read_bytes", "import_module"})
# One ingestion agent is constructed, in one helper, after its tool set is verified (O-SEC-10).
AGENT_SCOPE = ("agents/ingestion/", "orchestrate/ingest.py")
AGENT_HELPER = "build_ingestion_agent"
AGENT_VERIFY_NAMES = frozenset({"verify_agent_tools"})
# Every counter literal an M3 source path emits is a registry key (the change record §1, O-OPS4-1).
M3_PATH_PREFIXES = (
    "agents/ingestion/", "claims/", "cli/ingest.py", "entity/", "extraction/", "graph/",
    "ingest/", "markdown/", "orchestrate/ingest.py", "parse/", "publish/", "vector/",
)  # fmt: skip
M3_COUNTER_REGISTRIES = ("m1_events.json", "m2_events.json", "m3_events.json")
COUNTER_FACTORIES = frozenset({"counter", "m3_counter"})
COUNTER_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")


# --------------------------------------------------------------------------------------------
# Findings and results (no field can hold matched content).
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    scan: str
    rule: str
    path: str
    count: int


@dataclass(frozen=True)
class ScanResult:
    scan: str
    title: str
    findings: tuple[Finding, ...]
    files_scanned: int

    @property
    def matches(self) -> int:
        return sum(f.count for f in self.findings)


class Tally:
    """Counts matches per (rule, path); emits findings sorted for stable output."""

    def __init__(self, scan: str) -> None:
        self._scan = scan
        self._counts: Counter[tuple[str, str]] = Counter()

    def add(self, rule: str, path: str, n: int = 1) -> None:
        if n > 0:
            self._counts[(rule, path)] += n

    def findings(self) -> list[Finding]:
        return [
            Finding(self._scan, rule, path, n) for (rule, path), n in sorted(self._counts.items())
        ]


# --------------------------------------------------------------------------------------------
# The tree: enumeration without ever opening an env-style or key file.
# --------------------------------------------------------------------------------------------


def is_sensitive_name(name: str) -> bool:
    """Env-style and key-material file names: listed by name, never opened."""
    low = name.lower()
    return (
        low.startswith(".env")
        or low.endswith(".env")
        or ".env." in low
        or low.endswith(_KEY_SUFFIXES)
        or low.startswith(_KEY_PREFIXES)
        or low in _KEY_NAMES
    )


@dataclass(frozen=True)
class SourceFile:
    path: str  # posix, relative to the martes/ root; this is what a report prints
    rel: str  # posix, relative to the scanned root (package root for product files)
    top: str  # first package segment under the scanned root, or the module stem
    text: str | None
    tree: ast.Module | None


class ProductTree:
    """The files under ``martes/src/martes/`` and ``martes/tests/`` for one martes root."""

    def __init__(self, martes_root: Path) -> None:
        self.martes_root = martes_root
        self.sensitive: list[str] = []
        self.unscanned = 0
        self.product = self._collect(martes_root / "src" / "martes")
        self.tests = self._collect(martes_root / "tests")

    def _collect(self, root: Path) -> list[SourceFile]:
        out: list[SourceFile] = []
        if not root.is_dir():
            return out
        for path in sorted(root.rglob("*")):
            parts = path.relative_to(root).parts
            if any(p in SKIP_DIRS for p in parts):
                continue
            shown = path.relative_to(self.martes_root).as_posix()
            if path.is_symlink():
                self.unscanned += 1
                continue
            if not path.is_file():
                continue
            if is_sensitive_name(path.name):
                self.sensitive.append(shown)
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES:
                self.unscanned += 1
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            tree: ast.Module | None = None
            if path.suffix == ".py":
                try:
                    tree = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    tree = None
            top = parts[0] if len(parts) > 1 else Path(parts[0]).stem
            out.append(SourceFile(shown, "/".join(parts), top, text, tree))
        return out


# --------------------------------------------------------------------------------------------
# AST helpers.
# --------------------------------------------------------------------------------------------


def chain_idents(node: ast.AST) -> list[str]:
    """Identifiers along an attribute/call/subscript chain, outermost attribute first."""
    out: list[str] = []
    cur: ast.AST = node
    while True:
        if isinstance(cur, ast.Attribute):
            out.append(cur.attr)
            cur = cur.value
        elif isinstance(cur, ast.Name):
            out.append(cur.id)
            return out
        elif isinstance(cur, ast.Call):
            cur = cur.func
        elif isinstance(cur, ast.Subscript):
            cur = cur.value
        else:
            return out


def call_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _mod_match(module: str, banned: Iterable[str]) -> bool:
    return any(module == b or module.startswith(b + ".") for b in banned)


def typing_only_ids(tree: ast.Module) -> set[int]:
    """Node ids inside ``if TYPE_CHECKING:`` bodies (typing-only, never executed)."""
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            test = node.test
            name = test.id if isinstance(test, ast.Name) else getattr(test, "attr", "")
            if name == "TYPE_CHECKING":
                for stmt in node.body:
                    ids.update(id(n) for n in ast.walk(stmt))
    return ids


def import_candidates(node: ast.stmt) -> list[str]:
    """Absolute module names an import statement may bring in (``from a import b`` gives a, a.b)."""
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return [node.module] + [f"{node.module}.{a.name}" for a in node.names]
    return []


def runtime_imports(tree: ast.Module) -> Iterator[tuple[ast.stmt, list[str]]]:
    skip = typing_only_ids(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom) and id(node) not in skip:
            yield node, import_candidates(node)


def docstring_ids(tree: ast.Module) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            if node.body:
                first = node.body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    ids.add(id(first.value))
    return ids


def string_constants(tree: ast.Module) -> Iterator[tuple[ast.expr, str]]:
    """String constants that are not docstrings, with runtime assemblies folded (S-50r addendum).

    A node that folds to a string -- ``_fold`` (S-50r addendum): ``+`` chains over string
    constants, a constant f-string, ``"".join`` over constants -- is yielded once with the
    folded value and is not descended into, so its constant pieces are not reported
    separately. An expression with one non-constant operand cannot be folded and is descended
    into exactly as before: when the fold fails, the scan sees what it saw before (fail
    closed). ``%`` formatting and ``str.format`` are deliberately left unfolded.
    """
    docs = docstring_ids(tree)
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.expr) and (folded := _fold(node)) is not None:
            if isinstance(node, ast.Constant):
                if id(node) in docs:
                    continue
                yield node, folded  # for a string constant the fold is its own value
                continue
            yield node, folded
            continue
        stack.extend(ast.iter_child_nodes(node))


def package_of(f: SourceFile) -> str:
    return f.top


def parseable(files: Iterable[SourceFile]) -> Iterator[tuple[SourceFile, ast.Module]]:
    for f in files:
        if f.tree is not None:
            yield f, f.tree


def own_nodes(func: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """Nodes of a function body, without descending into nested functions, classes, lambdas."""
    stack: list[ast.AST] = list(func.body)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(
                child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
            ):
                stack.append(child)


# --------------------------------------------------------------------------------------------
# Scans. Each takes the tree and returns findings (path and count only).
# --------------------------------------------------------------------------------------------

Scan = Callable[[ProductTree], list[Finding]]


def scan_parse(tree: ProductTree) -> list[Finding]:
    """A file that cannot be parsed cannot be scanned: that is itself a finding (fail closed)."""
    t = Tally("CS-PARSE")
    for f in tree.product + tree.tests:
        if f.path.endswith(".py") and f.tree is None:
            t.add("unparseable-python", f.path)
    return t.findings()


def scan_mocks(tree: ProductTree) -> list[Finding]:
    """Mocks, fakes, test doubles and test-only switches in product code (rule 1)."""
    t = Tally("CS-MOCK")
    for f, mod in parseable(tree.product):
        for _stmt, cands in runtime_imports(mod):
            if any(_mod_match(c, MOCK_MODULES) for c in cands):
                t.add("mock-or-test-import", f.path)
        for node in ast.walk(mod):
            if isinstance(node, ast.Name) and node.id in MOCK_NAMES:
                t.add("mock-name", f.path)
            elif isinstance(node, ast.Attribute) and node.attr in MOCK_NAMES:
                t.add("mock-name", f.path)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                if FAKE_DEF_RE.search(node.name):
                    t.add("fake-definition", f.path)
            elif isinstance(node, ast.Compare):
                consts = [
                    value
                    for c in [node.left, *node.comparators]
                    if (value := _str_value(c)) is not None
                ]
                if any(
                    c in TEST_SWITCH_MODULE_NAMES for c in consts
                ) and "sys.modules" in ast.unparse(node):
                    t.add("test-switch", f.path)
        for _, value in string_constants(mod):
            if TEST_SWITCH_RE.match(value):
                t.add("test-switch", f.path)
    return t.findings()


def _is_abstract_exempt(
    func: ast.FunctionDef | ast.AsyncFunctionDef, protocol_ids: set[int]
) -> bool:
    if id(func) in protocol_ids:
        return True
    for dec in func.decorator_list:
        if {"abstractmethod", "overload"} & set(chain_idents(dec)):
            return True
    return False


def _protocol_function_ids(mod: ast.Module) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(mod):
        if isinstance(node, ast.ClassDef):
            bases = {i for b in node.bases for i in chain_idents(b)}
            if "Protocol" in bases:
                for item in node.body:
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                        ids.add(id(item))
    return ids


def _is_not_implemented(exc: ast.expr | None) -> bool:
    if exc is None:
        return False
    target = exc.func if isinstance(exc, ast.Call) else exc
    return isinstance(target, ast.Name) and target.id == "NotImplementedError"


def _is_noop_callback(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """A private ``_no_*`` function whose parameters are all ``_``-prefixed (see the config)."""
    if NOOP_CALLBACK_NAME_RE.match(func.name) is None:
        return False
    args = func.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if args.vararg is not None:
        params.append(args.vararg)
    if args.kwarg is not None:
        params.append(args.kwarg)
    return bool(params) and all(p.arg.startswith("_") for p in params)


def scan_placeholders(tree: ProductTree) -> list[Finding]:
    """Placeholder bodies, placeholder returns, NotImplementedError, marker comments."""
    t = Tally("CS-PLACEHOLDER")
    for f, mod in parseable(tree.product):
        protocol_ids = _protocol_function_ids(mod)
        for node in ast.walk(mod):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            exempt = _is_abstract_exempt(node, protocol_ids)
            body = list(node.body)
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                body = body[1:]
            if not exempt and node.name != "__init__":
                if not body:
                    t.add("placeholder-body", f.path)
                elif len(body) == 1:
                    only = body[0]
                    if isinstance(only, ast.Pass) or (
                        isinstance(only, ast.Expr)
                        and isinstance(only.value, ast.Constant)
                        and only.value.value is Ellipsis
                    ):
                        t.add("placeholder-body", f.path)
                    elif (
                        isinstance(only, ast.Return)
                        and (
                            only.value is None
                            or (isinstance(only.value, ast.Constant) and only.value.value is None)
                        )
                        and not _is_noop_callback(node)
                    ):
                        t.add("placeholder-body", f.path)
            for sub in own_nodes(node):
                if isinstance(sub, ast.Raise) and _is_not_implemented(sub.exc) and not exempt:
                    t.add("not-implemented-raise", f.path)
                if (
                    isinstance(sub, ast.Return)
                    and isinstance(sub.value, ast.Constant)
                    and isinstance(sub.value.value, str)
                    and PLACEHOLDER_STRING_RE.match(sub.value.value)
                ):
                    t.add("placeholder-return", f.path)
        if f.text is not None:
            try:
                for tok in tokenize.generate_tokens(io.StringIO(f.text).readline):
                    if tok.type == tokenize.COMMENT and PLACEHOLDER_COMMENT_RE.search(tok.string):
                        t.add("placeholder-marker", f.path)
            except (tokenize.TokenError, IndentationError, SyntaxError):
                pass
    return t.findings()


def scan_replay(tree: ProductTree) -> list[Finding]:
    """Replay imports and replay shapes in product code (DoD 5: no product replay)."""
    t = Tally("CS-REPLAY")
    replay_libs = (
        "vcr", "vcrpy", "betamax", "pytest_recording", "respx", "responses", "httpretty",
        "requests_mock", "pytest_httpx", "aioresponses",
    )  # fmt: skip
    for f, mod in parseable(tree.product):
        for _stmt, cands in runtime_imports(mod):
            segments = {seg for c in cands for seg in c.split(".")}
            if any(_mod_match(c, replay_libs) for c in cands) or segments & REPLAY_PATH_SEGMENTS:
                t.add("replay-import", f.path)
        for node in ast.walk(mod):
            names: list[str] = []
            if isinstance(node, ast.Name):
                names = [node.id]
            elif isinstance(node, ast.Attribute):
                names = [node.attr]
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                names = [node.name]
            if any(REPLAY_NAME_RE.search(n) for n in names):
                t.add("replay-name", f.path)
        for _, value in string_constants(mod):
            if value.lower().endswith((".har", ".cassette", "cassette.yaml", "cassettes")):
                t.add("replay-path", f.path)
    return t.findings()


def scan_p1(tree: ProductTree) -> list[Finding]:
    """P-1: no product module imports from, or opens a path under, ``martes/tests/``."""
    t = Tally("CS-P1")
    for f, mod in parseable(tree.product):
        for _stmt, cands in runtime_imports(mod):
            if any(_mod_match(c, TESTS_MODULES) for c in cands):
                t.add("imports-tests", f.path)
        for node in ast.walk(mod):
            if isinstance(node, ast.Call):
                name = call_name(node)
                if name in {"import_module", "__import__"} and node.args:
                    if (lit := _str_value(node.args[0])) is not None and _mod_match(
                        lit, TESTS_MODULES
                    ):
                        t.add("imports-tests", f.path)
                if name in PATH_CALL_NAMES:
                    for arg in node.args:
                        if (_str_value(arg)) in TESTS_PATH_PARTS:
                            t.add("tests-path", f.path)
            elif (
                isinstance(node, ast.BinOp)
                and isinstance(node.op, ast.Div)
                and (_str_value(node.right)) in TESTS_PATH_PARTS
            ):
                t.add("tests-path", f.path)
        for _, value in string_constants(mod):
            if TESTS_PATH_RE.search(value):
                t.add("tests-path", f.path)
    return t.findings()


def _is_fetch_run_id(node: ast.AST) -> bool:
    return (isinstance(node, ast.Name) and node.id == "fetch_run_id") or (
        isinstance(node, ast.Attribute) and node.attr == "fetch_run_id"
    )


def _str_const(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def scan_p2(tree: ProductTree) -> list[Finding]:
    """P-2, pattern-limited: no ``fetch_run_id`` bound from a literal, no literal ``db:`` id.

    The predicate itself (cited id's fetch_run_id equals the result's run_id) is a runtime fact
    and is tested where citations are built; this scan only fences the literal shapes.
    """
    t = Tally("CS-P2")
    for f, mod in parseable(tree.product):
        for node in ast.walk(mod):
            if (
                isinstance(node, ast.keyword)
                and node.arg == "fetch_run_id"
                and _str_value(node.value) is not None
            ):
                t.add("fetch-run-id-literal", f.path)
            elif isinstance(node, ast.Assign) and _str_value(node.value) is not None:
                if any(_is_fetch_run_id(tg) for tg in node.targets):
                    t.add("fetch-run-id-literal", f.path)
            elif (
                isinstance(node, ast.AnnAssign)
                and _str_value(node.value) is not None
                and _is_fetch_run_id(node.target)
            ):
                t.add("fetch-run-id-literal", f.path)
            elif isinstance(node, ast.Dict):
                for dkey, dval in zip(node.keys, node.values, strict=True):
                    if _str_value(dkey) == "fetch_run_id" and _str_value(dval) is not None:
                        t.add("fetch-run-id-literal", f.path)
        for _, value in string_constants(mod):
            if DB_ID_RE.match(value):
                t.add("literal-db-id", f.path)
    return t.findings()


def scan_p3(tree: ProductTree) -> list[Finding]:
    """P-3, pattern-limited: no stored bytes deserialised into a source-client response object."""
    t = Tally("CS-P3")
    for f, mod in parseable(tree.product):
        for _stmt, cands in runtime_imports(mod):
            if any(_mod_match(c, UNSAFE_DESERIALISER_MODULES) for c in cands):
                t.add("unsafe-deserialiser-import", f.path)
        for node in ast.walk(mod):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr not in DESERIALISE_CALLS:
                continue
            owner = chain_idents(node.func.value)
            if not owner or not owner[0].endswith("Response"):
                continue
            arg_idents = {
                i.lower()
                for arg in [*node.args, *(k.value for k in node.keywords)]
                for sub in ast.walk(arg)
                for i in (
                    [sub.id]
                    if isinstance(sub, ast.Name)
                    else [sub.attr]
                    if isinstance(sub, ast.Attribute)
                    else []
                )
            }
            if arg_idents & STORED_SOURCE_NAMES or any(
                i.startswith(("stored", "cached", "cas_", "blob")) for i in arg_idents
            ):
                t.add("stored-bytes-to-response", f.path)
    return t.findings()


def scan_http(tree: ProductTree) -> list[Finding]:
    """K-03: HTTP libraries, raw sockets and servers only where the design declares them."""
    t = Tally("CS-HTTP")
    for f, mod in parseable(tree.product):
        top = package_of(f)
        for _stmt, cands in runtime_imports(mod):
            for banned, allowed in {**HTTP_CLIENT_MODULES, **SCOPED_MODULES}.items():
                if any(_mod_match(c, [banned]) for c in cands) and top not in allowed:
                    t.add("network-import", f.path)
                    break
            else:
                if any(_mod_match(c, NETWORK_SERVER_MODULES) for c in cands):
                    t.add("server-import", f.path)
                elif any(_mod_match(c, PROVIDER_SDK_MODULES) for c in cands):
                    t.add("provider-sdk-import", f.path)
        for node in ast.walk(mod):
            if not isinstance(node, ast.Call):
                continue
            name = call_name(node)
            if name in {"import_module", "__import__"}:
                arg = node.args[0] if node.args else None
                lit = _str_value(arg)
                if lit is None:
                    t.add("dynamic-import-nonliteral", f.path)
                else:
                    banned_all = [
                        *HTTP_CLIENT_MODULES,
                        *SCOPED_MODULES,
                        *NETWORK_SERVER_MODULES,
                        *PROVIDER_SDK_MODULES,
                    ]
                    if _mod_match(lit, banned_all):
                        t.add("dynamic-import-banned", f.path)
            if name in SOCKET_CALL_NAMES and top != "egress":
                t.add("socket-call", f.path)
            if name in PROVIDER_CONSTRUCTORS:
                kwargs = {k.arg for k in node.keywords}
                if None not in kwargs and not (kwargs & PROVIDER_CLIENT_KWARGS):
                    t.add("provider-client-without-http-client", f.path)
            if name in SUBPROCESS_CALLS and node.args:
                first = node.args[0]
                words: list[str] = []
                if isinstance(first, ast.List | ast.Tuple):
                    words = [w for e in first.elts if (w := _str_value(e)) is not None]
                elif (whole := _str_value(first)) is not None:
                    words = whole.split()
                if any(Path(w).name in SUBPROCESS_NET_TOOLS for w in words):
                    t.add("subprocess-network-tool", f.path)
    return t.findings()


def scan_daemon_files(tree: ProductTree) -> list[Finding]:
    """K-03: no product code opens the daemon's files."""
    t = Tally("CS-DAEMONFILES")
    for f, mod in parseable(tree.product):
        for _, value in string_constants(mod):
            low = value.lower()
            if any(term in low for term in DAEMON_FILE_TERMS):
                t.add("daemon-path", f.path)
    return t.findings()


def _fd_number(node: ast.expr) -> bool:
    return (
        (
            isinstance(node, ast.Constant)
            and node.value in (1, 2)
            and not isinstance(node.value, bool)
        )
        or (isinstance(node, ast.Attribute) and node.attr in {"STDOUT_FILENO", "STDERR_FILENO"})
        or (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "fileno"
            and bool(set(chain_idents(node.func.value)) & STREAM_ATTRS)
        )
    )


def scan_logging(tree: ProductTree) -> list[Finding]:
    """K-31: logging or tracing setup, and writes to fd 1 or 2, only in C-23 (``obs``)."""
    t = Tally("CS-LOGGING")
    for f, mod in parseable(tree.product):
        if package_of(f) in OBS_PACKAGES:
            continue
        for stmt, cands in runtime_imports(mod):
            if any(_mod_match(c, LOGGING_MODULES) for c in cands):
                t.add("logging-or-tracing-import", f.path)
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "sys":
                if any(a.name in STREAM_ATTRS for a in stmt.names):
                    t.add("standard-stream-import", f.path)
        for node in ast.walk(mod):
            if isinstance(node, ast.Attribute):
                if (
                    node.attr in STREAM_ATTRS
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "sys"
                ):
                    t.add("standard-stream-reference", f.path)
                if node.attr in LOGGING_CONFIG_NAMES:
                    t.add("logging-setup-name", f.path)
            elif isinstance(node, ast.Name) and node.id in LOGGING_CONFIG_NAMES:
                t.add("logging-setup-name", f.path)
            elif isinstance(node, ast.Call):
                name = call_name(node)
                if name == "print":
                    target = next((k.value for k in node.keywords if k.arg == "file"), None)
                    if target is None:
                        t.add("print-to-stdout", f.path)
                elif name in PRINTLIKE_CALLS:
                    t.add("print-to-stdout", f.path)
                elif name == "write" and isinstance(node.func, ast.Attribute):
                    if (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "os"
                        and node.args
                    ):
                        if _fd_number(node.args[0]):
                            t.add("fd-write", f.path)
                elif name in FD_CALLS and node.args and any(_fd_number(a) for a in node.args):
                    t.add("fd-write", f.path)
                elif name == "open" and node.args and _fd_number(node.args[0]):
                    t.add("fd-write", f.path)
            elif isinstance(node, ast.Assign):
                for tg in node.targets:
                    if isinstance(tg, ast.Attribute) and tg.attr in EXCEPTHOOK_ATTRS:
                        t.add("excepthook-assign", f.path)
    return t.findings()


def _credential_target(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())


def _looks_like_secret(value: str) -> bool:
    low = value.lower()
    if len(value) < 20 or any(ch.isspace() for ch in value):
        return False
    if (
        ENV_STYLE_VALUE_RE.match(value)
        or "://" in value
        or value.startswith(("/", "./", "~", "<", "$"))
    ):
        return False
    if "placeholder" in low or low.startswith(("your", "example", "changeme", "canary-")):
        return False
    return _entropy(value) >= 3.5


def scan_credentials(tree: ProductTree) -> list[Finding]:
    """K-19: credential-shaped literals, canary values, and env/key files in the product tree."""
    t = Tally("CS-CRED")
    for path in tree.sensitive:
        if path.startswith("src/martes/"):
            t.add("env-or-key-file-in-product-tree", path)
    for f in tree.product:
        if f.text is None:
            continue
        for rule, pattern in CREDENTIAL_TEXT_RULES:
            t.add(rule, f.path, len(pattern.findall(f.text)))
        if not any(f.rel.startswith(p) for p in CANARY_EXEMPT_PREFIXES):
            t.add("canary-value", f.path, len(CANARY_RE.findall(f.text)))
        if f.tree is None:
            continue
        for node in ast.walk(f.tree):
            pairs: list[tuple[str | None, ast.AST | None]] = []
            if isinstance(node, ast.Assign):
                pairs = [(_credential_target(tg), node.value) for tg in node.targets]
            elif isinstance(node, ast.AnnAssign):
                pairs = [(_credential_target(node.target), node.value)]
            elif isinstance(node, ast.keyword):
                pairs = [(node.arg, node.value)]
            elif isinstance(node, ast.Dict):
                pairs = [(_str_value(k), v) for k, v in zip(node.keys, node.values, strict=True)]
            for name, value in pairs:
                if (
                    name
                    and CREDENTIAL_NAME_RE.search(name)
                    and (secret := _str_value(value)) is not None
                    and _looks_like_secret(secret)
                ):
                    t.add("credential-literal", f.path)
    return t.findings()


def scan_pass_sites(tree: ProductTree) -> list[Finding]:
    """K-47: ``StructuredInputPass`` is built only in ingest, doctor and the proving runner."""
    t = Tally("CS-PASS")
    definers = {
        f.path
        for f, mod in parseable(tree.product)
        if any(isinstance(n, ast.ClassDef) and n.name == SIP_CLASS for n in ast.walk(mod))
    }
    for f, mod in parseable(tree.product):
        if (
            package_of(f) in PASS_ALLOWED_PACKAGES
            or f.path in PASS_ALLOWED_PATHS
            or f.path in definers
        ):
            continue
        names = {SIP_CLASS}
        for node in ast.walk(mod):
            if isinstance(node, ast.ImportFrom):
                names.update(a.asname for a in node.names if a.name == SIP_CLASS and a.asname)
        for node in ast.walk(mod):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in names:
                    t.add("pass-construction", f.path)
                elif isinstance(func, ast.Attribute) and (
                    func.attr in names
                    or (isinstance(func.value, ast.Name) and func.value.id in names)
                ):
                    t.add("pass-construction", f.path)
                elif call_name(node) in {"__new__", "model_construct", "model_copy"} and node.args:
                    if any(isinstance(a, ast.Name) and a.id in names for a in node.args):
                        t.add("pass-construction", f.path)
            elif isinstance(node, ast.ClassDef):
                if any(isinstance(b, ast.Name) and b.id in names for b in node.bases):
                    t.add("pass-subclass", f.path)
    return t.findings()


def scan_tls(tree: ProductTree) -> list[Finding]:
    """N3-5: no ``verify=False`` or ``CERT_NONE`` in martes/src or martes/tests."""
    t = Tally("CS-TLS")
    for f in tree.product + tree.tests:
        if f.tree is not None:
            for node in ast.walk(f.tree):
                if isinstance(node, ast.keyword) and node.arg == "verify":
                    if isinstance(node.value, ast.Constant) and node.value.value is False:
                        t.add("verify-false", f.path)
                elif isinstance(node, ast.Name) and node.id in TLS_UNSAFE_NAMES:
                    t.add("tls-unsafe-name", f.path)
                elif isinstance(node, ast.Attribute) and node.attr in TLS_UNSAFE_NAMES:
                    t.add("tls-unsafe-name", f.path)
                elif isinstance(node, ast.Assign):
                    for tg in node.targets:
                        if isinstance(tg, ast.Attribute) and tg.attr == "check_hostname":
                            if isinstance(node.value, ast.Constant) and node.value.value is False:
                                t.add("check-hostname-false", f.path)
                        elif (
                            isinstance(tg, ast.Attribute)
                            and tg.attr == "_create_default_https_context"
                        ):
                            t.add("tls-unsafe-name", f.path)
                elif isinstance(node, ast.ImportFrom) and any(
                    a.name in TLS_UNSAFE_NAMES for a in node.names
                ):
                    t.add("tls-unsafe-name", f.path)
        elif f.text is not None and Path(f.path).suffix.lower() in TLS_CONFIG_SUFFIXES:
            t.add("tls-config-off", f.path, len(TLS_CONFIG_RE.findall(f.text)))
    return t.findings()


def _discovered_hook_names(tree: ProductTree) -> set[str]:
    """Extension-hook names defined in ``audit/`` (S-06a is written separately from this scan)."""
    names: set[str] = set()
    for f, mod in parseable(tree.product):
        if package_of(f) not in AUDIT_PACKAGES:
            continue
        for node in ast.walk(mod):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                if HOOK_DISCOVERY_RE.search(node.name) and HOOK_DISCOVERY_VERB_RE.search(node.name):
                    names.add(node.name)
    return names


def _empty_literal(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Tuple | ast.List):
        return not node.elts
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id in {"tuple", "list"} and not node.args and not node.keywords
    return False


def scan_otel_logs(tree: ProductTree) -> list[Finding]:
    """The change record: ``log_record_processors`` stays empty; no OTel logs API; no
    instrument_print."""
    t = Tally("CS-OTELLOG")
    for f, mod in parseable(tree.product):
        for _stmt, cands in runtime_imports(mod):
            if any(_mod_match(c, OTEL_LOGS_MODULES) or "_log_exporter" in c for c in cands):
                t.add("otel-logs-import", f.path)
            if any(c.rsplit(".", 1)[-1] == INSTRUMENT_PRINT for c in cands):
                t.add("instrument-print", f.path)
        handled: set[int] = set()
        for node in ast.walk(mod):
            if isinstance(node, ast.keyword) and node.arg == LOG_RECORD_PROCESSORS:
                if not _empty_literal(node.value):
                    t.add("log-record-processors-nonempty", f.path)
            elif isinstance(node, ast.Assign | ast.AnnAssign):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for tg in targets:
                    if _credential_target(tg) == LOG_RECORD_PROCESSORS:
                        handled.add(id(tg))
                        if not _empty_literal(node.value):
                            t.add("log-record-processors-nonempty", f.path)
            elif isinstance(node, ast.Dict):
                for dkey, dval in zip(node.keys, node.values, strict=True):
                    if _str_value(dkey) == LOG_RECORD_PROCESSORS and not _empty_literal(dval):
                        t.add("log-record-processors-nonempty", f.path)
        for node in ast.walk(mod):
            ident: str | None = None
            if isinstance(node, ast.Name):
                ident = node.id
            elif isinstance(node, ast.Attribute):
                ident = node.attr
            if ident is None:
                continue
            if ident == LOG_RECORD_PROCESSORS and id(node) not in handled:
                t.add("log-record-processors-reference", f.path)
            elif ident in OTEL_LOGS_NAMES:
                t.add("otel-logs-name", f.path)
            elif ident == INSTRUMENT_PRINT:
                t.add("instrument-print", f.path)
        for _, value in string_constants(mod):
            if value == INSTRUMENT_PRINT:
                t.add("instrument-print", f.path)
    return t.findings()


def _add_leaves(node: ast.expr) -> list[ast.expr]:
    """Operands of a ``+`` chain, flattened."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _add_leaves(node.left) + _add_leaves(node.right)
    return [node]


def _const_str(node: ast.expr) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _assembled_pieces(node: ast.AST) -> list[str] | None:
    """Constant pieces of a string assembled from parts (``+``, ``"".join([...])``, f-string).

    Non-constant parts are dropped, so ``"test_tag_" + x + "created"`` still reads as the kind.
    Returns None when the node is not an assembly.
    """
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [c for leaf in _add_leaves(node) if (c := _const_str(leaf)) is not None]
    if isinstance(node, ast.JoinedStr):
        return [c for leaf in node.values if (c := _const_str(leaf)) is not None]
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and node.args
        and isinstance(node.args[0], ast.List | ast.Tuple)
    ):
        sep = _const_str(node.func.value) or ""
        elements = [c for e in node.args[0].elts if (c := _const_str(e)) is not None]
        spaced: list[str] = []
        for element in elements:
            spaced.extend([sep, element] if spaced else [element])
        return spaced
    return None


def _hook_string(value: str, discovered: set[str]) -> bool:
    return bool(HOOK_NAME_RE.search(value)) or value in discovered


def _string_findings(
    t: Tally, f: SourceFile, mod: ast.Module, discovered: set[str], in_audit: bool
) -> None:
    """String-based reach to the hook and kinds: getattr names, concatenation, split literals."""
    covered: set[int] = set()
    for node in ast.walk(mod):
        pieces = _assembled_pieces(node)
        if pieces is None or id(node) in covered:
            continue
        for sub in ast.walk(node):
            if sub is not node and isinstance(sub, ast.BinOp):
                covered.add(id(sub))
        joined = "".join(pieces)
        singles_hit = any(
            any(k in p for k in TEST_KINDS) or (not in_audit and _hook_string(p, discovered))
            for p in pieces
        )
        if singles_hit:
            continue  # a piece names it outright: the plain-string rules below count it
        if any(k in joined for k in TEST_KINDS) or (
            not in_audit and _hook_string(joined, discovered)
        ):
            covered.add(id(node))  # the folded constant must not report again in the string pass
            t.add("assembled-string", f.path)
    if f.text is None:
        return
    for node, value in string_constants(mod):
        if id(node) in covered:
            continue
        if any(k in value for k in TEST_KINDS):
            segment = ast.get_source_segment(f.text, node) or ""
            if not any(k in segment for k in TEST_KINDS):
                t.add("assembled-string", f.path)  # implicit concatenation of adjacent literals
        elif not in_audit and _hook_string(value, discovered):
            t.add("extension-hook-string", f.path)


def _calls_in_context(
    node: ast.AST, chain: tuple[str, ...] = ()
) -> Iterator[tuple[ast.Call, tuple[str, ...]]]:
    """Every call with the chain of enclosing class and function names."""
    for child in ast.iter_child_nodes(node):
        inner = chain
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            inner = (*chain, child.name)
        if isinstance(child, ast.Call):
            yield child, chain
        yield from _calls_in_context(child, inner)


def _fold(node: ast.expr) -> str | None:
    """The string a constant expression builds (``+``, join of constants, constant f-string).

    The S-50r addendum's fold instrument: every literal-exact comparison the scans make may read
    what this returns instead, so a name or value assembled at runtime from string constants is
    judged as the exact literal it builds. Only ``+``, ``"".join`` over constants and
    fully-constant f-strings fold; ``%`` and ``str.format`` deliberately do not.
    """
    literal = _const_str(node)
    if literal is not None:
        return literal
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left), _fold(node.right)
        return left + right if left is not None and right is not None else None
    if isinstance(node, ast.JoinedStr):
        parts = [_const_str(v) for v in node.values]
        return "".join(p for p in parts if p is not None) if None not in parts else None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.List | ast.Tuple)
    ):
        sep = _const_str(node.func.value)
        items = [_fold(e) for e in node.args[0].elts]
        if sep is not None and None not in items:
            return sep.join(i for i in items if i is not None)
    return None


def _str_value(node: ast.AST | None) -> str | None:
    """A string literal, or an assembled string that folds fully to one (S-50r addendum)."""
    return _fold(node) if isinstance(node, ast.expr) else None


def _folded_getattr_name(node: ast.Call) -> str | None:
    """The folded name argument of a ``getattr`` call, only when it is not a plain literal.

    A plain string lookup (`getattr(mod, "NAME")`) is already reported by the string limbs;
    the folded forms exist to catch the shape the string limbs cannot see.
    """
    if (
        call_name(node) == "getattr"
        and len(node.args) >= 2
        and not _const_str(node.args[1])
        and (folded := _fold(node.args[1])) is not None
    ):
        return folded
    return None


def _folded_getattr_names(mod: ast.Module) -> dict[int, str]:
    """The folded name arguments of ``getattr`` calls that are not plain literals, by node id.

    A plain string lookup (`getattr(mod, "NAME")`) is already reported by the string limbs;
    the folded forms exist to catch the shape the string limbs cannot see.
    """
    names: dict[int, str] = {}
    for node in ast.walk(mod):
        if isinstance(node, ast.Call) and (folded := _folded_getattr_name(node)) is not None:
            names[id(node.args[1])] = folded
    return names


def _egress_stems(tree: ProductTree) -> set[str]:
    return {
        Path(f.rel).stem
        for f in tree.product
        if f.top == "egress" and f.rel.endswith(".py") and Path(f.rel).stem != "__init__"
    }


def _touches_egress_modules(mod: ast.Module, stems: set[str]) -> bool:
    """Whether the file holds a ``martes.egress`` module object (so reflection could reach it)."""
    for node in ast.walk(mod):
        if isinstance(node, ast.Import):
            if any(_mod_match(a.name, ["martes.egress"]) for a in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names = {a.name for a in node.names}
            if node.module == "martes" and "egress" in names:
                return True
            if node.module == "martes.egress" and (names & stems or "*" in names):
                return True
        elif isinstance(node, ast.Call) and call_name(node) in {"import_module", "__import__"}:
            arg = node.args[0] if node.args else None
            literal = _const_str(arg) if arg is not None else None
            if literal is None or _mod_match(literal, ["martes.egress"]):
                return True
    return False


def _degraded_surface(t: Tally, f: SourceFile, mod: ast.Module, stems: set[str]) -> None:
    """``probe()`` and ``.degraded`` outside doctor and the defining module, and reflection."""
    touches = _touches_egress_modules(mod, stems)
    for node in ast.walk(mod):
        if isinstance(node, ast.Attribute):
            if node.attr == DEGRADED_FIELD and isinstance(node.ctx, ast.Load):
                t.add("degraded-field-read", f.path)
            elif node.attr == DEGRADED_PROBE_METHOD:
                t.add("probe-reference", f.path)
            elif node.attr == "__dict__" and touches:
                t.add("dynamic-egress-access", f.path)
        elif isinstance(node, ast.Call):
            name = call_name(node)
            if name == "getattr" and len(node.args) >= 2:
                folded = _fold(node.args[1])
                if folded in {DEGRADED_FIELD, DEGRADED_PROBE_METHOD}:
                    t.add("degraded-surface-string", f.path)
                elif touches and not _const_str(node.args[1]):
                    t.add("dynamic-egress-access", f.path)
            elif name == "vars" and touches:
                t.add("dynamic-egress-access", f.path)


def scan_degraded_classifier(tree: ProductTree) -> list[Finding]:
    """E-2: only ``cli/doctor.py`` reaches ``info_probe_degraded`` (the egress package defines it).

    Elsewhere in ``martes/src`` any import, name, attribute, string (including ``getattr`` by name
    or an assembled string) or star import of ``martes.egress`` is a finding. In the three allowed
    files each call must sit in its one named context: ``OptimadeClient.probe`` in the defining
    module, ``_optimade_failure`` in doctor, and none in the package ``__init__``.

    R13-2 (the change record): outside ``cli/doctor.py`` and ``egress/services.py`` it is also a
    finding to read ``.degraded``, to reference ``.probe`` (so ``(await c.probe()).degraded`` fires
    twice), to ``getattr`` either name, and, in a file holding an egress module object, to reach
    attributes by a name the scan cannot fold (``vars``, ``__dict__``, a computed ``getattr``).
    """
    t = Tally("CS-DEGRADED")
    stems = _egress_stems(tree)
    for f, mod in parseable(tree.product):
        if f.path not in DEGRADED_FIELD_PATHS:
            _degraded_surface(t, f, mod, stems)
        if f.path in DEGRADED_CALL_CONTEXTS:
            context = DEGRADED_CALL_CONTEXTS[f.path]
            for call, chain in _calls_in_context(mod):
                if call_name(call) != DEGRADED_CLASSIFIER:
                    continue
                if not context or chain[-len(context) :] != context:
                    t.add("degraded-classifier-call-site", f.path)
            continue
        for node in ast.walk(mod):
            if isinstance(node, ast.Name) and node.id == DEGRADED_CLASSIFIER:
                t.add("degraded-classifier-reference", f.path)
            elif isinstance(node, ast.Attribute) and node.attr == DEGRADED_CLASSIFIER:
                t.add("degraded-classifier-reference", f.path)
            elif isinstance(node, ast.ImportFrom):
                if any(a.name == DEGRADED_CLASSIFIER for a in node.names):
                    t.add("degraded-classifier-reference", f.path)
                if (
                    node.level == 0
                    and node.module is not None
                    and _mod_match(node.module, ["martes.egress"])
                    and any(a.name == "*" for a in node.names)
                ):
                    t.add("degraded-classifier-star-import", f.path)
            elif isinstance(node, ast.Import):
                if any(a.name.rsplit(".", 1)[-1] == DEGRADED_CLASSIFIER for a in node.names):
                    t.add("degraded-classifier-reference", f.path)
        covered: set[int] = set()
        for node in ast.walk(mod):
            pieces = _assembled_pieces(node)
            if pieces is None or id(node) in covered:
                continue
            for sub in ast.walk(node):
                if sub is not node and isinstance(sub, ast.BinOp):
                    covered.add(id(sub))
            if not any(DEGRADED_CLASSIFIER in p for p in pieces) and DEGRADED_CLASSIFIER in "".join(
                pieces
            ):
                covered.add(id(node))  # the folded constant must not report again in the pass
                t.add("degraded-classifier-string", f.path)
        for node, value in string_constants(mod):
            if id(node) in covered:
                continue
            if DEGRADED_CLASSIFIER in value:
                t.add("degraded-classifier-string", f.path)
    return t.findings()


def scan_degraded_imports(tree: ProductTree) -> list[Finding]:
    """The change record: ``info_probe_degraded`` is imported by name only where the design
    admits it.

    The admitted importers are ``cli/doctor.py`` (from ``martes.egress`` or its ``services``
    module) and the package ``egress/__init__.py`` re-exporting from ``.services``. Any other
    importing file, or an admitted file importing it from another module, is a finding, as is a
    star import of a ``martes.egress`` module anywhere outside the egress package.
    """
    t = Tally("CS-DEGRADED-IMPORT")
    for f, mod in parseable(tree.product):
        for node in ast.walk(mod):
            if not isinstance(node, ast.ImportFrom):
                continue
            source = "." * node.level + (node.module or "")
            if any(a.name == DEGRADED_CLASSIFIER for a in node.names):
                if source not in DEGRADED_IMPORT_SOURCES.get(f.path, frozenset()):
                    t.add("degraded-import-not-admitted", f.path)
            if (
                any(a.name == "*" for a in node.names)
                and package_of(f) != "egress"
                and _mod_match(source, ["martes.egress"])
                and f.path != DEGRADED_CALLER_PATH
            ):
                t.add("degraded-star-import", f.path)
    return t.findings()


def scan_test_kinds(tree: ProductTree) -> list[Finding]:
    """v7: no test audit kind string in product; no extension-hook use outside ``audit/``."""
    t = Tally("CS-TESTKIND")
    discovered = _discovered_hook_names(tree)
    for f in tree.product:
        if f.text is not None:
            t.add("test-kind-string", f.path, sum(f.text.count(k) for k in TEST_KINDS))
        if f.tree is None:
            continue
        in_audit = package_of(f) in AUDIT_PACKAGES
        _string_findings(t, f, f.tree, discovered, in_audit)
        if in_audit:
            continue
        for node in ast.walk(f.tree):
            idents: list[str] = []
            if isinstance(node, ast.Name):
                idents = [node.id]
            elif isinstance(node, ast.Attribute):
                idents = [node.attr]
            elif isinstance(node, ast.ImportFrom):
                idents = [a.name for a in node.names]
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                idents = [node.name]
            if any(HOOK_NAME_RE.search(i) or i in discovered for i in idents):
                t.add("extension-hook-outside-audit", f.path)
    return t.findings()


def _git(root: Path, *args: str) -> tuple[int, str]:
    exe = shutil.which("git")
    if exe is None:
        return 127, ""
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell, git resolved by absolute path
        [exe, *args], cwd=root, capture_output=True, text=True, check=False
    )
    return proc.returncode, proc.stdout


def scan_git_history(tree: ProductTree) -> list[Finding]:
    """DoD 0 (a recorded decision): ``git log --all`` holds no env/key/run-config path; one
    exclusions root."""
    t = Tally("CS-GITLOG")
    rc, top = _git(tree.martes_root, "rev-parse", "--show-toplevel")
    if rc != 0:
        t.add("git-unavailable", "git:repository")
        return t.findings()
    repo = Path(top.strip())
    rc, raw = _git(repo, "log", "--all", "--raw", "--no-abbrev", "--no-renames", "--pretty=format:")
    if rc != 0:
        t.add("git-unavailable", "git:log")
        return t.findings()
    history: dict[str, list[tuple[str, str]]] = {}
    for line in raw.splitlines():
        if not line.startswith(":") or "\t" not in line:
            continue
        meta, path = line.split("\t", 1)
        fields = meta.split()
        if len(fields) >= 5:
            history.setdefault(path, []).append((fields[2], fields[3]))  # old blob, new blob
    for path in sorted(history):
        if not (is_sensitive_name(Path(path).name) or path.startswith(RUN_CONFIG_PREFIX)):
            continue
        bound = HISTORICAL_FIXTURE_BLOBS.get(path)
        if bound is not None and all(
            old in {ZERO_BLOB, bound} and new in {ZERO_BLOB, bound} for old, new in history[path]
        ):
            continue
        t.add("sensitive-path-in-history", path)
    rc, roots = _git(repo, "rev-list", "--all", "--max-parents=0")
    root_commits = [r for r in roots.splitlines() if r]
    if rc != 0 or len(root_commits) != 1:
        t.add("root-commits-not-one", "git:history", max(1, len(root_commits)))
    else:
        rc, files = _git(repo, "ls-tree", "-r", "--name-only", root_commits[0])
        extra = [p for p in files.splitlines() if p and p != ".gitignore"]
        if rc != 0 or ".gitignore" not in files.splitlines() or extra:
            t.add("first-commit-not-exclusions-only", "git:root-commit", max(1, len(extra)))
    missing = 0
    for sample in EXPECTED_IGNORED:
        rc, _ = _git(repo, "check-ignore", "-q", "--no-index", sample)
        if rc != 0:
            missing += 1
    t.add("exclusion-missing", ".gitignore", missing)
    rc, remotes = _git(repo, "remote")
    t.add("remote-configured", "git:config", len([r for r in remotes.splitlines() if r]))
    return t.findings()


def _local_names(mod: ast.Module, names: frozenset[str] | set[str]) -> set[str]:
    """``names`` plus every ``as`` alias a ``from ... import`` gives one of them."""
    local = set(names)
    for node in ast.walk(mod):
        if isinstance(node, ast.ImportFrom):
            local.update(a.asname for a in node.names if a.name in names and a.asname)
    return local


def _defined_names(mod: ast.Module, names: frozenset[str] | set[str]) -> set[str]:
    return {
        n.name
        for n in ast.walk(mod)
        if isinstance(n, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and n.name in names
    }


def _is_own_object(node: ast.Attribute) -> bool:
    return isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"}


def scan_daemon_zone(tree: ProductTree) -> list[Finding]:
    """FU-M0-22, re-pointed (the change record): only ``llm/`` owns the zone, the client and the
    route.

    Three limbs, all on product code outside ``llm/``: no module builds the ``daemon`` zone or
    reads the client's private ``_http``; and no module speaks the systemone route -- neither the
    ``SYSTEMONE_PATH`` symbol (an import, an alias or even a local redefinition) nor the
    ``/v1/systemone`` literal may appear, in identifiers or in non-docstring strings. A module
    building a second client for the route is caught by these limbs (and by CS-HTTP, which keeps
    the network libraries out of every package but ``egress/``).
    """
    t = Tally("CS-DAEMONZONE")
    for f, mod in parseable(tree.product):
        if package_of(f) in DAEMON_ZONE_PACKAGES:
            continue
        defined = _defined_names(mod, DAEMON_ZONE_NAMES)
        names = _local_names(mod, DAEMON_ZONE_NAMES) - defined
        route_names = _local_names(mod, {SYSTEMONE_PATH_NAME})
        folded_getattr_names = _folded_getattr_names(mod)
        for node in ast.walk(mod):
            if isinstance(node, ast.Name) and node.id in names:
                t.add("daemon-zone-reference", f.path)
            elif isinstance(node, ast.Attribute):
                if node.attr in names:
                    t.add("daemon-zone-reference", f.path)
                elif node.attr in route_names:
                    t.add("systemone-route-reference", f.path)
                elif node.attr in DAEMON_PRIVATE_CLIENT_ATTRS and not _is_own_object(node):
                    t.add("daemon-private-client", f.path)
            elif (
                isinstance(node, ast.Call)
                and call_name(node) == "getattr"
                and _folded_getattr_name(node) == SYSTEMONE_PATH_NAME
            ):
                # a name assembled at runtime: a lookup of the route symbol, not a literal string
                t.add("systemone-route-reference", f.path)
            elif isinstance(node, ast.Name) and node.id in route_names:
                t.add("systemone-route-reference", f.path)
        if f.path in DAEMON_REEXPORT_PATHS:
            continue
        for node, value in string_constants(mod):
            if folded_getattr_names.get(id(node)) == SYSTEMONE_PATH_NAME:
                continue  # the folded lookup was reported as a reference; not also a string
            if value in DAEMON_ZONE_NAMES and value not in defined:
                t.add("daemon-zone-string", f.path)
            elif value in DAEMON_PRIVATE_CLIENT_ATTRS:
                t.add("daemon-private-client", f.path)
            elif value == SYSTEMONE_ROUTE or value == SYSTEMONE_PATH_NAME:
                t.add("systemone-route-string", f.path)
    return t.findings()


def _gate_names_in(node: ast.AST, names: set[str]) -> bool:
    return isinstance(node, ast.Name) and node.id in names


def scan_gate_pass(tree: ProductTree) -> list[Finding]:
    """S-40, re-pointed: the gate passes and the sealed reply's mint stay inside their owners.

    ``GatePassIssuer(``, ``RenderIssuer(`` and ``DocumentIssuer(`` only under ``policy/``;
    ``GatePass(``, ``RenderPass(`` and ``DocumentPass(`` only in ``llm/gate.py``; the private mint
    symbols (``_MINT``, ``_MINTED``, ``_RENDER_MINTED``, ``_DOCUMENT_MINTED``) never imported or
    read across modules. The change record: the sealed ``ClassifierReply`` joined the gate
    evidence chain, so its mint function -- the one ``GatePassIssuer`` accepts a reply
    through -- belongs to ``llm/``: outside it, ``mint_reply``
    is neither imported nor aliased and called, nor named by a string constant. S85 (8e §9) and
    S88: the name sets carry every pass kind and every issuer, and the lookup limb compares
    against their union, so a widened set does not silently stop the limb from firing.
    """
    t = Tally("CS-GATEPASS")
    for f, mod in parseable(tree.product):
        issuer_ok = package_of(f) in GATE_ISSUER_PACKAGES
        pass_ok = f.path == GATE_PASS_PATH
        reply_mint_ok = package_of(f) in REPLY_MINT_PACKAGES
        issuer = _local_names(mod, GATE_ISSUER_CLASSES)
        gate_pass = _local_names(mod, GATE_PASS_CLASSES)
        reply_mint = _local_names(mod, {REPLY_MINT_FUNCTION})
        both = issuer | gate_pass
        folded_getattr_names = _folded_getattr_names(mod)
        for node in ast.walk(mod):
            if isinstance(node, ast.Call):
                name = call_name(node)
                func = node.func
                base = func.value if isinstance(func, ast.Attribute) else None
                if name in issuer:
                    if not issuer_ok:
                        t.add("issuer-construction", f.path)
                elif name in gate_pass:
                    if not pass_ok:
                        t.add("gate-pass-construction", f.path)
                elif not reply_mint_ok and name in reply_mint:
                    t.add("reply-mint-construction", f.path)
                elif name in INDIRECT_CONSTRUCTION_CALLS:
                    refs = [*node.args, *(k.value for k in node.keywords)]
                    if base is not None:
                        # ``GatePass.__new__(...)``, ``GatePass.model_construct()``
                        refs.append(base)
                    if any(_gate_names_in(a, both) for a in refs):
                        t.add("indirect-construction", f.path)
                    if (
                        not reply_mint_ok
                        and name == "getattr"
                        and _folded_getattr_name(node) == REPLY_MINT_FUNCTION
                    ):
                        # a mint name assembled at runtime: reaching the mint, not naming a string
                        t.add("reply-mint-construction", f.path)
            elif isinstance(node, ast.ClassDef):
                if any(_gate_names_in(b, both) for b in node.bases):
                    t.add("gate-pass-subclass", f.path)
            elif isinstance(node, ast.ImportFrom):
                if any(a.name in GATE_MINT_NAMES for a in node.names):
                    t.add("mint-import", f.path)
                if not reply_mint_ok and any(a.name == REPLY_MINT_FUNCTION for a in node.names):
                    t.add("reply-mint-import", f.path)
            elif isinstance(node, ast.Attribute):
                if node.attr in GATE_MINT_NAMES and not _is_own_object(node):
                    t.add("mint-reference", f.path)
                elif not reply_mint_ok and node.attr == REPLY_MINT_FUNCTION:
                    t.add("reply-mint-construction", f.path)
        for node, value in string_constants(mod):
            if folded_getattr_names.get(id(node)) == REPLY_MINT_FUNCTION:
                continue  # the folded lookup was reported as a reference; not also a string
            if value in GATE_MINT_NAMES:
                t.add("mint-reference", f.path)
            elif not reply_mint_ok and value == REPLY_MINT_FUNCTION:
                t.add("reply-mint-string", f.path)
        # A class name as a string is data (``__all__``, a pass-kind label) unless it is used to
        # look the class up: ``getattr(module, "GatePass")`` or ``namespace["GatePass"]`` -- by a
        # literal or a name assembled at runtime ("Gate" + "Pass").
        if f.path != GATE_PASS_PATH:
            for node in ast.walk(mod):
                lookup: ast.expr | None = None
                if isinstance(node, ast.Call) and call_name(node) in {"getattr", "import_module"}:
                    lookup = node.args[1] if len(node.args) > 1 else None
                elif isinstance(node, ast.Subscript):
                    lookup = node.slice
                if lookup is not None and _str_value(lookup) in GATE_LOOKUP_NAMES:
                    t.add("gate-pass-lookup", f.path)
    return t.findings()


def scan_request_surfaces(tree: ProductTree) -> list[Finding]:
    """S-50r / the design record: the classifier's retired request surfaces are unaddressable.

    ``images`` -- documented on the same route, never used by this product -- may appear nowhere
    in the product tree: no identifier (a name, an attribute, a parameter, a call keyword, a
    definition) and no string constant. ``options``, ``stream``, ``format`` and ``think`` are
    retired request keys that occur as ordinary English words elsewhere in the tree, so their
    limb is scoped to ``llm/`` and ``egress/`` -- the two packages that can send a body to the
    daemon -- and to the shapes a request key takes: a string constant and a call's keyword.
    Pattern-limited (K-19); the body's exact key set is pinned by F-33c's closed-key tests.
    """
    t = Tally("CS-REQUESTSURFACES")
    for f, mod in parseable(tree.product):
        in_daemon_packages = package_of(f) in RETIRED_REQUEST_PACKAGES
        for node in ast.walk(mod):
            image_ident: str | None = None
            if isinstance(node, ast.Name):
                image_ident = node.id
            elif isinstance(node, (ast.Attribute, ast.arg, ast.keyword)):
                image_ident = node.attr if isinstance(node, ast.Attribute) else node.arg
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                image_ident = node.name
            elif isinstance(node, ast.alias):
                image_ident = node.asname or node.name.rsplit(".", 1)[-1]
            if image_ident == IMAGES_SURFACE:
                t.add("images-surface", f.path)
            if in_daemon_packages:
                if isinstance(node, ast.Attribute) and node.attr in RETIRED_REQUEST_KEYS:
                    t.add("retired-request-key", f.path)
                elif isinstance(node, ast.Call) and any(
                    (k.arg or "") in RETIRED_REQUEST_KEYS for k in node.keywords
                ):
                    t.add("retired-request-key", f.path)
        for _, value in string_constants(mod):
            if value == IMAGES_SURFACE:
                t.add("images-surface", f.path)
            elif in_daemon_packages and value in RETIRED_REQUEST_KEYS:
                t.add("retired-request-key", f.path)
    return t.findings()


# --- S-62a F-01: the pass hierarchy is sealed ----------------------------------------------------

PASS_SEALED_PATHS = frozenset(
    {
        "src/martes/egress/passes.py",
        "src/martes/llm/gate.py",
        "src/martes/llm/passes.py",
    }
)
PASS_BASE_CLASS = "DaemonPass"  # noqa: S105 - a class name, not a secret
PASS_KIND_CLASSES = frozenset({"GatePass", "StructuredInputPass"})


def _pass_class_defs(mod: ast.Module) -> list[ast.ClassDef]:
    """The pass classes of one pass module: the base, the kinds, and whatever derives from them.

    Two rounds so a pass class deriving from another pass class of the same module is found
    whatever order the file declares them in.
    """
    classes = [c for c in mod.body if isinstance(c, ast.ClassDef)]
    bases: set[str] = {PASS_BASE_CLASS, *PASS_KIND_CLASSES}
    out: list[ast.ClassDef] = []
    for _ in range(2):
        for c in classes:
            if c.name in bases or any(isinstance(b, ast.Name) and b.id in bases for b in c.bases):
                bases.add(c.name)
                if c.name not in {x.name for x in out}:
                    out.append(c)
    return out


def _slots_declared(c: ast.ClassDef) -> bool:
    for item in c.body:
        if not isinstance(item, ast.Assign | ast.AnnAssign):
            continue
        targets = item.targets if isinstance(item, ast.Assign) else [item.target]
        if any(isinstance(t, ast.Name) and t.id == "__slots__" for t in targets):
            return True
    return False


def _has_raising_guard(c: ast.ClassDef, name: str) -> bool:
    return any(
        isinstance(item, ast.FunctionDef)
        and item.name == name
        and any(isinstance(node, ast.Raise) for node in ast.walk(item))
        for item in c.body
    )


def _self_writes(c: ast.ClassDef) -> int:
    """Attribute writes to ``self`` in the class's own methods (a pass assigns via
    ``object.__setattr__`` only)."""
    names: list[ast.expr] = []
    for fn in (x for x in c.body if isinstance(x, ast.FunctionDef | ast.AsyncFunctionDef)):
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign):
                names.extend(node.targets)
            elif isinstance(node, ast.AnnAssign | ast.AugAssign):
                names.append(node.target)
    return sum(
        1
        for t in names
        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self"
    )


def scan_pass_sealed(tree: ProductTree) -> list[Finding]:
    """S-62a F-01: every pass type in the pass modules is immutable.

    A pass class declares ``__slots__`` (instances keep no ``__dict__``), defines raising
    ``__setattr__``/``__delattr__`` guards in its own body, and never writes ``self.<attr>``
    (its ``__init__`` assigns through ``object.__setattr__``, like the sealed sibling contracts
    do). A bare attribute write on a pass is exactly the hole F-01 found: a minted pass re-pointed
    at another run, or a payload swapped after minting.
    """
    t = Tally("CS-PASSIMMUTABLE")
    for f, mod in parseable(tree.product):
        if f.path not in PASS_SEALED_PATHS:
            continue
        for c in _pass_class_defs(mod):
            if not _slots_declared(c):
                t.add("pass-class-dict", f.path)
            if not (_has_raising_guard(c, "__setattr__") and _has_raising_guard(c, "__delattr__")):
                t.add("pass-class-mutable", f.path)
            if (writes := _self_writes(c)) > 0:
                t.add("pass-attr-write", f.path, writes)
    return t.findings()


# --- S-62a F-08: classified-first is asserted, not only ordered ----------------------------------

CLASSIFIED_FIRST_FILE = "src/martes/orchestrate/triage.py"
DECLARED_ORDER_FILE = "src/martes/config/protected.py"
CLASSIFIED_FIRST_ORDER: tuple[str, ...] = (
    "layer_1_rules",
    "layer_2_classifier",
    "gate_pass_issued",
    "remote_roles",
)


def _declared_classified_first(tree: ProductTree) -> list[str]:
    for f, mod in parseable(tree.product):
        if f.path != DECLARED_ORDER_FILE:
            continue
        for item in mod.body:
            if not isinstance(item, ast.Assign | ast.AnnAssign):
                continue
            names = item.targets if isinstance(item, ast.Assign) else [item.target]
            if not isinstance(item.value, ast.Tuple):
                continue
            if any(isinstance(x, ast.Name) and x.id == "_CLASSIFIED_FIRST" for x in names):
                return [
                    e.value
                    for e in item.value.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)
                ]
    return []


def scan_classified_first(tree: ProductTree) -> list[Finding]:
    """S-62a F-08: ``policy.classified_first`` is declared, and the triage path asserts it holds.

    The declared stage sequence is exactly the classified-first one, and in ``orchestrate/triage
    .py`` the classifier's gate call precedes the stage execution the gate pass guards. The
    ordering used to hold by code order alone, with nothing reading the declared sequence.
    """
    t = Tally("CS-CLASSIFIEDFIRST")
    if _declared_classified_first(tree) != list(CLASSIFIED_FIRST_ORDER):
        t.add("declared-order-changed", DECLARED_ORDER_FILE)
    for f, mod in parseable(tree.product):
        if f.path != CLASSIFIED_FIRST_FILE:
            continue
        gate_line: int | None = None
        stages_line: int | None = None
        for node in ast.walk(mod):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "gate":
                gate_line = node.lineno if gate_line is None else gate_line
            elif isinstance(func, ast.Name) and func.id == "_stages":
                stages_line = node.lineno if stages_line is None else stages_line
        if gate_line is None or stages_line is None:
            t.add("classified-first-shape-changed", f.path)
        elif stages_line < gate_line:
            t.add("stages-before-gate", f.path)
    return t.findings()


def _rank_runtime_imports(mod: ast.Module) -> list[str]:
    """Module names imported outside an ``if TYPE_CHECKING:`` body, at any nesting."""
    found: list[str] = []

    def visit(nodes: Iterable[ast.stmt]) -> None:
        for node in nodes:
            if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.dump(node.test):
                visit(node.orelse)
                continue
            if isinstance(node, ast.Import):
                found.extend(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.append(node.module)
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.stmt):
                    visit([child])

    visit(mod.body)
    return found


def scan_rank_purity(tree: ProductTree) -> list[Finding]:
    """C-16: ``rank`` does no I/O, reads no clock, draws no random number, keeps no state."""
    t = Tally("CS-RANKPURE")
    for f, mod in parseable(tree.product):
        if package_of(f) not in RANK_PACKAGES:
            continue
        for name in _rank_runtime_imports(mod):
            if name.split(".")[0] in RANK_BANNED_MODULES:
                t.add("impure-import", f.path)
            elif any(name == m or name.startswith(m + ".") for m in RANK_BANNED_MARTES):
                t.add("effectful-martes-import", f.path)
        for node in ast.walk(mod):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in RANK_BANNED_CALLS:
                    t.add("impure-call", f.path)
            elif isinstance(node, ast.Global | ast.Nonlocal):
                t.add("mutable-state", f.path)
    return t.findings()


def _parents(tree: ast.Module) -> dict[int, ast.AST]:
    """Parent links, so "the enclosing function of this call" can be answered."""
    out: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            out[id(child)] = node
    return out


def _enclosing_function(
    parents: dict[int, ast.AST], node: ast.AST
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    current = parents.get(id(node))
    while current is not None:
        if isinstance(current, ast.FunctionDef | ast.AsyncFunctionDef):
            return current
        current = parents.get(id(current))
    return None


def _is_text_value(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return True
    return isinstance(node, ast.Call) and call_name(node) == "format"


def _first_argument(call: ast.Call, keyword: str | None = None) -> ast.AST | None:
    if call.args:
        return call.args[0]
    if keyword is not None:
        return next((k.value for k in call.keywords if k.arg == keyword), None)
    return None


def scan_template_only(tree: ProductTree) -> list[Finding]:
    """D5 / O-SEC3-3: no caller-assembled text reaches ``Store.query``/``Store.update``.

    The rule is scoped two ways, because a bare ``.query(...)`` also names SQLite's
    ``Database.query`` (which legitimately builds SQL from module constants): a call in the
    ``graph/`` package, or a call whose receiver reads as a store (``self._store``,
    ``graph_store``), carries SPARQL. There the query text must be a value the caller did not
    build (a shipped template's text); a literal, f-string, ``%`` or ``+`` concatenation, or
    ``.format`` argument fails. Inside the store module the two calls are the design's own:
    ``query``/``apply_template`` take ``template.text``, and the one built text — ``DROP GRAPH``
    — is allowed only in a function that validates the IRI first.

    A caller that aliases the store to a name with no ``store`` in it and builds text is outside
    this pattern's reach; the type fence (``substitutions``) is the primary control and this scan
    is the design's stated secondary alarm.
    """
    t = Tally("CS-TEMPLATE")
    for f, mod in parseable(tree.product):
        in_graph = f.rel.startswith("graph/")
        parents = _parents(mod)
        for node in ast.walk(mod):
            if not isinstance(node, ast.Call) or call_name(node) not in QUERY_METHODS:
                continue
            receiver = chain_idents(node.func.value) if isinstance(node.func, ast.Attribute) else []
            store_like = any("store" in name.lower() for name in receiver)
            if not (in_graph or store_like):
                continue
            text = _first_argument(node)
            if isinstance(text, ast.Attribute) and text.attr == "text":
                continue
            if f.path == GRAPH_STORE_MODULE and call_name(node) == "update":
                enclosing = _enclosing_function(parents, node)
                guarded = enclosing is not None and any(
                    isinstance(inner, ast.Call) and call_name(inner) == "validate_graph_iri"
                    for inner in ast.walk(enclosing)
                )
                if not guarded:
                    t.add("update-text-unvalidated", f.path)
                continue
            if _is_text_value(text):
                t.add("assembled-query-text", f.path)
        for node in ast.walk(mod):
            if isinstance(node, ast.Call) and call_name(node) == "Store":
                if f.path != GRAPH_STORE_MODULE:
                    t.add("store-opened-elsewhere", f.path)
    return t.findings()


def _static_prefix(node: ast.AST | None) -> str | None:
    """A literal's text, or a simple f-string's leading constant parts (before any value)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for part in node.values:
            if not isinstance(part, ast.Constant) or not isinstance(part.value, str):
                break
            parts.append(part.value)
        return "".join(parts)
    return None


def scan_eval_tree(tree: ProductTree) -> list[Finding]:
    """O-SEC2-7: no product code opens a path under the eval tree, by path component.

    The literal test round 2 used missed ``evals/...`` reached through ``os.open``, a ``Path``
    constructor or ``import_module``; this walks every opener call and splits the literal (or
    the simple f-string's static prefix) on ``/``. A path computed from configuration at run
    time is outside the rule's reach and is attestation-grade, as the design states. The eval
    package's own root reader is the one named exception: it *is* the eval tree's door.
    """
    t = Tally("CS-EVALTREE")
    for f, mod in parseable(tree.product):
        if f.path in EVAL_ROOT_READERS:
            continue
        for node in ast.walk(mod):
            if not isinstance(node, ast.Call) or call_name(node) not in OPENER_CALLS:
                continue
            text = _static_prefix(_first_argument(node, keyword="name"))
            if text is None:
                continue
            if any(component == "evals" for component in text.split("/")):
                t.add("eval-tree-path", f.path)
    return t.findings()


def _position(node: ast.AST) -> tuple[int, int]:
    return (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))


def scan_agent_construction(tree: ProductTree) -> list[Finding]:
    """O-SEC-10: one ingestion agent, one construction site, tools verified before it.

    Scoped, not global: three ``Agent(...)`` sites already ship outside ``martes/agents/`` and
    are not claimed (design §B.6.5). The rule fires on a construction in ``agents/ingestion/``
    or ``orchestrate/ingest.py`` outside ``build_ingestion_agent``, and on a helper that
    constructs before it calls ``verify_agent_tools`` (or never calls it). Neither file set
    exists until S11 lands; until then the scan has nothing to fire on, which is the honest
    state and not a pass it grants.
    """
    t = Tally("CS-AGENTCONSTRUCT")
    for f, mod in parseable(tree.product):
        if not any(f.rel.startswith(prefix) for prefix in AGENT_SCOPE):
            continue
        parents = _parents(mod)
        for node in ast.walk(mod):
            if not isinstance(node, ast.Call) or call_name(node) != "Agent":
                continue
            enclosing = _enclosing_function(parents, node)
            if enclosing is None or enclosing.name != AGENT_HELPER:
                t.add("agent-construction-outside-helper", f.path)
        if f.rel != "agents/ingestion/__init__.py":
            continue
        for node in ast.walk(mod):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if node.name != AGENT_HELPER:
                continue
            calls = [inner for inner in ast.walk(node) if isinstance(inner, ast.Call)]
            verifies = [c for c in calls if call_name(c) in AGENT_VERIFY_NAMES]
            constructions = [c for c in calls if call_name(c) == "Agent"]
            if not constructions:
                continue
            if not verifies or min(map(_position, verifies)) > min(map(_position, constructions)):
                t.add("agent-tools-unverified", f.path)
    return t.findings()


def _registry_counters(martes_root: Path) -> set[str]:
    """Every counter name the three event registries declare, read as data (no import)."""
    names: set[str] = set()
    for registry in M3_COUNTER_REGISTRIES:
        path = martes_root / "src" / "martes" / "obs" / "schema" / registry
        try:
            document = json.loads(path.read_bytes())
        except (OSError, ValueError):
            continue

        def walk(node: object) -> None:
            if isinstance(node, dict):
                counter = node.get("counter")
                if isinstance(counter, dict):
                    name = counter.get("name")
                    if isinstance(name, str) and COUNTER_NAME_RE.fullmatch(name):
                        names.add(name)
                elif isinstance(counter, str) and COUNTER_NAME_RE.fullmatch(counter):
                    names.add(counter)
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(document)
    return names


def _in_m3_path(rel: str) -> bool:
    return any(
        rel == prefix or (prefix.endswith("/") and rel.startswith(prefix))
        for prefix in M3_PATH_PREFIXES
    )


def scan_counter_literals(tree: ProductTree) -> list[Finding]:
    """O-OPS4-1: every counter literal an M3 source path emits is a registry key.

    The boundary is the **path set**, not a hand-list of call sites: an existing M1/M2 file
    using the open factory is out of scope by path, and a newly added M3 file is in scope by
    path. A literal that no registry names fails, and a computed argument fails for both
    factories — the closed-counter claim becomes an instrument instead of prose.
    """
    t = Tally("CS-COUNTERLITERAL")
    registered = _registry_counters(tree.martes_root)
    for f, mod in parseable(tree.product):
        if not _in_m3_path(f.rel):
            continue
        for node in ast.walk(mod):
            if not isinstance(node, ast.Call) or call_name(node) not in COUNTER_FACTORIES:
                continue
            argument = _first_argument(node, keyword="name")
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                if argument.value not in registered:
                    t.add("counter-literal-unregistered", f.path)
            else:
                t.add("counter-argument-computed", f.path)
    return t.findings()


SCANS: dict[str, tuple[str, Scan]] = {
    "CS-PARSE": ("files that cannot be parsed", scan_parse),
    "CS-MOCK": ("mocks, fakes, test doubles, test switches", scan_mocks),
    "CS-PLACEHOLDER": ("placeholder bodies and returns", scan_placeholders),
    "CS-REPLAY": ("replay imports and shapes", scan_replay),
    "CS-P1": ("P-1: product reaches into tests", scan_p1),
    "CS-P2": ("P-2: literal fetch_run_id and db ids", scan_p2),
    "CS-P3": ("P-3: stored bytes into response objects", scan_p3),
    "CS-HTTP": ("K-03: HTTP, sockets, servers outside C-04", scan_http),
    "CS-DAEMONFILES": ("K-03: the daemon's files", scan_daemon_files),
    "CS-OTELLOG": (
        "the change record: no OTel log-record path, no instrument_print",
        scan_otel_logs,
    ),
    "CS-LOGGING": ("K-31: logging, tracing, fd 1 and 2 outside C-23", scan_logging),
    "CS-CRED": ("K-19: credential and canary values", scan_credentials),
    "CS-PASS": ("K-47: StructuredInputPass construction sites", scan_pass_sites),
    "CS-DAEMONZONE": (
        "FU-M0-22: the daemon zone, its client and the systemone route belong to llm/",
        scan_daemon_zone,
    ),
    "CS-GATEPASS": (
        "S-40: GatePass, GatePassIssuer and the sealed reply's mint, at their one home",
        scan_gate_pass,
    ),
    "CS-REQUESTSURFACES": (
        "the design record: the classifier never sends images/options/stream/format/think",
        scan_request_surfaces,
    ),
    "CS-PASSIMMUTABLE": ("S-62a F-01: every pass type is immutable", scan_pass_sealed),
    "CS-CLASSIFIEDFIRST": (
        "S-62a F-08: the classifier call precedes the stages the gate pass guards",
        scan_classified_first,
    ),
    "CS-RANKPURE": ("C-16: rank is pure (no I/O, clock, randomness, state)", scan_rank_purity),
    "CS-TEMPLATE": (
        "D5: no caller-assembled text reaches Store.query/Store.update",
        scan_template_only,
    ),
    "CS-EVALTREE": ("O-SEC2-7: no product code opens the eval tree", scan_eval_tree),
    "CS-AGENTCONSTRUCT": (
        "O-SEC-10: one ingestion agent construction site, tools verified first",
        scan_agent_construction,
    ),
    "CS-COUNTERLITERAL": (
        "O-OPS4-1: every counter literal in an M3 path is a registry key",
        scan_counter_literals,
    ),
    "CS-TLS": ("N3-5: certificate verification left on", scan_tls),
    "CS-DEGRADED": ("E-2: only doctor reaches info_probe_degraded", scan_degraded_classifier),
    "CS-DEGRADED-IMPORT": (
        "the change record: info_probe_degraded imported from doctor only",
        scan_degraded_imports,
    ),
    "CS-TESTKIND": ("v7: test audit kinds and the extension hook", scan_test_kinds),
    "CS-GITLOG": ("DoD 0: git history", scan_git_history),
}


def run_scans(tree: ProductTree, ids: Iterable[str] | None = None) -> list[ScanResult]:
    results: list[ScanResult] = []
    for scan_id in ids if ids is not None else SCANS:
        title, fn = SCANS[scan_id]
        results.append(
            ScanResult(scan_id, title, tuple(fn(tree)), len(tree.product) + len(tree.tests))
        )
    return results


def render(results: list[ScanResult], tree: ProductTree | None = None) -> str:
    """Path and count only. There is no matched content anywhere to print."""
    lines: list[str] = []
    for r in results:
        lines.append(f"{r.scan}: {len(r.findings)} finding(s), {r.matches} match(es) [{r.title}]")
        for f in r.findings:
            lines.append(f"  {f.rule}  {f.path}  count={f.count}")
    if tree is not None:
        lines.append(
            f"files scanned: product={len(tree.product)} tests={len(tree.tests)}; "
            f"env/key files not opened: {len(tree.sensitive)}; "
            f"non-text files skipped: {tree.unscanned}"
        )
        lines.extend(f"  not opened (by name): {p}" for p in tree.sensitive)
    return "\n".join(lines)


_DEFAULT_ROOT = Path(__file__).resolve().parents[3]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="martes product-code scans (path and count only)")
    parser.add_argument("--martes-root", type=Path, default=_DEFAULT_ROOT)
    parser.add_argument("--scan", action="append", default=[], choices=sorted(SCANS))
    parser.add_argument("--list", action="store_true", help="list scan ids and exit")
    ns = parser.parse_args(argv)
    if ns.list:
        for scan_id, (title, _) in SCANS.items():
            print(f"{scan_id}  {title}")
        return 0
    tree = ProductTree(ns.martes_root)
    results = run_scans(tree, ns.scan or None)
    print(render(results, tree))
    return 1 if any(r.findings for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
