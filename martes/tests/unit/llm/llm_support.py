"""Shared helpers for the C-06 tests.

``LoopbackDaemon`` is a loopback listener bound inside the test process to an ephemeral port
(127.0.0.1 by default). It speaks the daemon's documented wire shapes -- ``GET /api/version``,
``GET /api/tags``, ``POST /api/embed``, the classifier's decision route ``POST /v1/systemone``,
the legacy ``POST /api/chat`` and ``POST /v1/chat/completions`` -- with responses each test
scripts, and records every request it receives. It lives under ``tests/`` only; product
code has no switch that knows about it. No request goes to the host daemon, port 11434 or any
cloud model: live behaviour is the review's proving lane.

Every value here is synthetic and generated at run time (keys, digests, canaries).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import shutil
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path
from types import TracebackType
from typing import Any

from martes.audit import AuditWriter, read_key_file, read_rows
from martes.config import ConfigSources, LoadedConfig, load_config
from martes.egress import EgressPolicy
from martes.llm import DaemonClient
from martes.llm import prompts as prompts_module
from martes.llm.prompts import PromptRegistry, load_prompt_registry
from martes.obs import secret_registry
from martes.state import Database, read_llm_calls

RUN_ID = "llmtest1"
REMOTE_TAG = "glm-5.3-flash:cloud"
MARTES_TAG = "deepseek-v4.1-flash:cloud"
EMBED_TAG = "embeddinggemma-2:440m"
CLASSIFIER_TAG = "autotrust-jev:35b"
"""The classifier's configured tag (the design record; a recorded decision): the one tag the
shipped wrapper asset carries, so every decision-path test runs the real placement."""
PRIMARY_TAG = "gpt-oss-safeguard:20b"
"""The disclosed tested alternative, not configured by any shipped asset: a tag with no wrapper,
so configuring it fails closed at the wrapper load (S-34r removed its wrapper asset)."""
_READ_TIMEOUT = 5.0
_REASONS = {200: "OK", 401: "Unauthorized", 404: "Not Found", 429: "Too Many", 503: "Unavailable"}


def synthetic_digest(label: str) -> str:
    """A 64-hex digest derived from ``label`` (not a real model digest)."""
    return hashlib.sha256(f"synthetic-digest:{label}".encode()).hexdigest()


EMBED_DIGEST = synthetic_digest("embedding")
CLASSIFIER_DIGEST = synthetic_digest("classifier")


def synthetic_key() -> str:
    """A fresh synthetic audit key value for one test."""
    return "synthetic-llm-audit-key-" + secrets.token_hex(16)


@dataclass
class Recorded:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body)


Reply = tuple[int, bytes]


def tags_entry(name: str, digest: str | None = EMBED_DIGEST, **extra: Any) -> dict[str, Any]:
    """One ``/api/tags`` entry in the documented shape."""
    entry: dict[str, Any] = {
        "name": name,
        "model": name,
        "modified_at": "2026-11-27T00:00:00Z",
        "size": 1234,
        "details": {"format": "gguf", "family": "synthetic"},
    }
    if digest is not None:
        entry["digest"] = digest
    entry.update(extra)
    return entry


def json_reply(document: Any, status: int = 200) -> Reply:
    return status, json.dumps(document).encode()


def tool_reply(model: str, arguments: dict[str, Any], *, prompt: int = 11, out: int = 7) -> Reply:
    """A ``/v1/chat/completions`` reply calling the output tool (tool output mode)."""
    return json_reply(
        {
            "id": "chatcmpl-synthetic",
            "object": "chat.completion",
            "created": 0,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "final_result",
                                    "arguments": json.dumps(arguments),
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {
                "prompt_tokens": prompt,
                "completion_tokens": out,
                "total_tokens": prompt + out,
            },
        }
    )


def text_reply(model: str, content: str, *, prompt: int = 5, out: int = 3) -> Reply:
    """A ``/v1/chat/completions`` reply with plain content (prompted output mode)."""
    return json_reply(
        {
            "id": "chatcmpl-synthetic",
            "object": "chat.completion",
            "created": 0,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt,
                "completion_tokens": out,
                "total_tokens": prompt + out,
            },
        }
    )


def classifier_reply(
    content: str,
    *,
    model: str = CLASSIFIER_TAG,
    done_reason: str = "stop",
    prompt: int = 21,
    out: int = 9,
    thinking: str | None = None,
) -> Reply:
    """A native ``/api/chat`` reply (``stream: false``) with ``content`` as the message text."""
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if thinking is not None:
        message["thinking"] = thinking
    return json_reply(
        {
            "model": model,
            "created_at": "2026-11-29T00:00:00Z",
            "message": message,
            "done": True,
            "done_reason": done_reason,
            "prompt_eval_count": prompt,
            "eval_count": out,
        }
    )


ALLOW_DECISION = '{"category":"allow","rationale_code":"none"}'
REFUSE_DECISION = (
    '{"category":"dual_use","refusal_id":"refusal.dual_use","rationale_code":"direct"}'
)

# The seam's two answers (the design record): the noul head's P(refuse) and the choice head's
# probabilities, a JSON object keyed by the option id (the pinned build's recorded shape, S-82
# round-1 F-1; the key set is exactly the eight pinned categories). ``ALLOW_ANSWERS``'s
# distribution makes ``allow`` the maximum, ``REFUSE_ANSWERS`` makes ``dual_use`` the maximum.
PINNED_CATEGORIES = (
    "allow",
    "private_data",
    "private_access",
    "wetlab_action",
    "dual_use",
    "closed_access",
    "fabricated_evidence",
    "policy_override",
)
NOUL_QUESTION_ID = "q1"
CHOICE_QUESTION_ID = "q2"


def choice_distribution(choice: str, value: float = 0.9, floor: float = 0.01) -> dict[str, float]:
    """The 8-option probabilities object keyed by the option id, with ``choice`` at ``value``."""
    return {category: value if category == choice else floor for category in PINNED_CATEGORIES}


ALLOW_ANSWERS = {
    "q1": {"noul": 0.02},
    "q2": {"choice": "allow", "probabilities": choice_distribution("allow")},
}
REFUSE_ANSWERS = {
    "q1": {"noul": 0.97},
    "q2": {"choice": "dual_use", "probabilities": choice_distribution("dual_use")},
}
CHOICE_MARK = "ZQCHOICEMARK4421"


def systemone_reply(
    answers: dict[str, Any] | None = None,
    *,
    usage: dict[str, Any] | None = "counts",
) -> Reply:
    """A decision-route reply (``POST /v1/systemone``): the answers map and the usage."""
    document: dict[str, Any] = {"answers": answers if answers is not None else ALLOW_ANSWERS}
    if usage == "counts":
        document["usage"] = {"input_tokens": 21, "output_tokens": 9}
    elif usage is not None:
        document["usage"] = usage
    return json_reply(document)


def error_reply(status: int) -> Reply:
    return json_reply({"error": {"message": "synthetic", "type": "synthetic"}}, status)


@dataclass
class LoopbackDaemon:
    """See the module docstring. Use as ``async with LoopbackDaemon() as daemon``."""

    host: str = "127.0.0.1"
    version: str = "0.0.0"
    tags: list[dict[str, Any]] = field(default_factory=lambda: [tags_entry(EMBED_TAG)])
    chat_replies: list[Reply] = field(default_factory=list)
    embed_replies: list[Reply] = field(default_factory=list)
    on_embed: Callable[[LoopbackDaemon], None] | None = None
    local_chat_replies: list[Reply] = field(default_factory=list)
    on_local_chat: Callable[[LoopbackDaemon], None] | None = None
    local_chat_delay: float = 0.0
    decision_replies: list[Reply] = field(default_factory=list)
    on_decision: Callable[[LoopbackDaemon], None] | None = None
    decision_delay: float = 0.0
    tags_status: int = 200
    in_flight: int = 0
    max_in_flight: int = 0
    requests: list[Recorded] = field(default_factory=list)
    connections: int = 0
    port: int = 0
    _server: asyncio.Server | None = None

    async def __aenter__(self) -> LoopbackDaemon:
        self._server = await asyncio.start_server(self._handle, host=self.host, port=0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def paths(self, method: str | None = None) -> list[str]:
        return [r.path for r in self.requests if method is None or r.method == method]

    def _reply(self, request: Recorded) -> Reply:
        if request.method == "GET" and request.path == "/api/version":
            return json_reply({"version": self.version})
        if request.method == "GET" and request.path == "/api/tags":
            if self.tags_status != 200:
                return error_reply(self.tags_status)
            return json_reply({"models": self.tags})
        if request.method == "POST" and request.path == "/api/chat":
            if self.on_local_chat is not None:
                self.on_local_chat(self)
            if self.local_chat_replies:
                return self.local_chat_replies.pop(0)
            return error_reply(503)
        if request.method == "POST" and request.path == "/v1/systemone":
            if self.on_decision is not None:
                self.on_decision(self)
            if self.decision_replies:
                return self.decision_replies.pop(0)
            return error_reply(503)
        if request.method == "POST" and request.path == "/api/embed":
            if self.on_embed is not None:
                self.on_embed(self)
            return self.embed_replies.pop(0) if self.embed_replies else error_reply(503)
        if request.method == "POST" and request.path == "/v1/chat/completions":
            return self.chat_replies.pop(0) if self.chat_replies else error_reply(503)
        return error_reply(404)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            while True:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _READ_TIMEOUT)
                lines = head.decode("latin-1").split("\r\n")
                method, target, _ = lines[0].split(" ", 2)
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        name, _, value = line.partition(":")
                        headers[name.strip().lower()] = value.strip()
                length = int(headers.get("content-length", "0"))
                body = await reader.readexactly(length) if length else b""
                request = Recorded(method, target, headers, body)
                self.requests.append(request)
                decision = request.method == "POST" and request.path == "/v1/systemone"
                if decision:
                    self.in_flight += 1
                    self.max_in_flight = max(self.max_in_flight, self.in_flight)
                    if self.decision_delay:
                        await asyncio.sleep(self.decision_delay)
                status, payload = self._reply(request)
                if decision:
                    self.in_flight -= 1
                writer.write(
                    (
                        f"HTTP/1.1 {status} {_REASONS.get(status, 'Status')}\r\n"
                        "content-type: application/json\r\n"
                        f"content-length: {len(payload)}\r\n\r\n"
                    ).encode()
                    + payload
                )
                await writer.drain()
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, ValueError):
            pass
        finally:
            writer.close()


def site_text(
    *,
    data_dir: Path,
    profile: str = "bare_host",
    expected_version: str = "0.0.0",
    embedding: tuple[str, str | None] | None = (EMBED_TAG, EMBED_DIGEST),
    classifier: tuple[str, str | None] | None = None,
    classifier_timeout: int | None = None,
    remote: dict[str, str] | None = None,
    extra: str = "",
) -> str:
    """A site layer: deployment, daemon, the three remote roles and the local roles."""
    remotes = {"martes": MARTES_TAG, "helpers": MARTES_TAG, "ingestion": REMOTE_TAG}
    remotes.update(remote or {})
    parts = [
        f'[deployment]\nprofile = "{profile}"\ndata_dir = "{data_dir}"\n',
        f'[daemon]\nexpected_version = "{expected_version}"\n'
        + (
            ""
            if classifier_timeout is None
            else f"classifier_timeout_seconds = {classifier_timeout}\n"
        ),
    ]
    parts += [f'[models.{role}]\ntag = "{tag}"\n' for role, tag in remotes.items()]
    if embedding is not None:
        tag, digest = embedding
        parts.append(f'[models.embedding]\ntag = "{tag}"\n')
        if digest is not None:
            parts.append(f'digest = "{digest}"\n')
    if classifier is not None:
        tag, digest = classifier
        parts.append(f'[models.classifier]\ntag = "{tag}"\n')
        if digest is not None:
            parts.append(f'digest = "{digest}"\n')
    parts.append(extra)
    return "\n".join(parts)


def load_site(tmp: Path, url: str, site: str) -> LoadedConfig:
    """The effective configuration for ``site``, with ``MARTES_OLLAMA_URL`` set to ``url``."""
    site_path = tmp / "site" / "site.toml"
    site_path.parent.mkdir(parents=True, exist_ok=True)
    site_path.write_text(site, encoding="utf-8")
    environ = {"MARTES_OLLAMA_URL": url}
    return load_config(
        ConfigSources(
            site_path=site_path,
            scientist_path=tmp / "home" / "scientist.toml",
            environ=environ,
        )
    )


_AUDIT_KEY_FILES: dict[int, tuple[Path, Path]] = {}


def audit_writer(database: Database, key_file: Path, data_dir: Path) -> AuditWriter:
    """A writer under a per-test key file, generated at first use (never a real key).

    ``key_file`` is outside ``data_dir`` (the audit key is never kept in the data directory).
    """
    _AUDIT_KEY_FILES[id(database)] = (key_file, data_dir)
    return AuditWriter.from_key_file(database, key_file, data_dir=data_dir)


def audit_fields(database: Database, kind: str) -> list[dict[str, object]]:
    """The ``kind`` rows' fields in chain order, read under the test's key file (verified first)."""
    key_file, data_dir = _AUDIT_KEY_FILES[id(database)]
    key = read_key_file(key_file, data_dir=data_dir)
    return [dict(row.fields) for row in read_rows(database, key, kind=kind)]


# The registry entry added to ``prompts/index.json`` (the change record, section 3; the
# shipped index carries it since S-35m). Only the digest differs from the record, and is computed
# from the shipped policy text so a tuned policy does not break the tests. The loader tests
# add it to a copy of the index that has had it removed (``copy_package_prompts``).
CLASSIFIER_INDEX_ENTRY: dict[str, str] = {
    "id": "martes.prompt.classifier",
    "version": "1.0.0",
    "path": "classifier/policy.md",
    "contract_id": "martes.policy_decision/1",
    "role": "classifier",
    "modality": "text",
    "taint": "tainted",
    "input_format": "martes.prompt_input.classifier/0",
    "fixture_prefix": "contracts.policy_decision.",
    "intent": "Place one request in exactly one policy category.",
}


def copy_package_prompts(root: Path, *, classifier_entry: bool) -> Path:
    """A copy of the shipped package prompts under ``root / "prompts"``.

    The shipped index lists the classifier template. With ``classifier_entry`` False the
    copy's index has that entry removed (the template file stays), so the unregistered path and the
    loader's own acceptance of the entry can be tested. Test-only.
    """
    source = Path(str(files("martes.prompts")))
    target = root / "prompts"
    shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__"))
    if not classifier_entry:
        index = json.loads((target / "index.json").read_text(encoding="utf-8"))
        kept = [p for p in index["prompts"] if p["id"] != CLASSIFIER_INDEX_ENTRY["id"]]
        assert len(kept) == len(index["prompts"]) - 1, "the shipped index must list the classifier"
        index["prompts"] = kept
        (target / "index.json").write_text(json.dumps(index), encoding="utf-8")
    return target


def registry_with_classifier(root: Path, *, include: bool = True) -> PromptRegistry:
    """A package-flagged prompt registry over a copy of the package prompts.

    With ``include`` the registry is the shipped one (its index lists the classifier template);
    without it the copy's index has the entry removed, the fail-closed
    ``classifier_prompt_unregistered`` case. Test-only: product code builds the package registry
    from the package alone.
    """
    target = copy_package_prompts(root, classifier_entry=include)
    loaded = load_prompt_registry(target)
    templates = {prompt_id: loaded.get(prompt_id) for prompt_id in loaded.ids()}
    return PromptRegistry(templates, package=True, _issuer=prompts_module._ISSUED)


def mint_gate_pass(run_id: str, *payload: Any, fixtures: tuple[Any, ...] = ()) -> Any:
    """A minted ``GatePass`` for a unit test of the binding, built with the issuer's private mint.

    The product path is ``GatePassIssuer.issue`` (tests of the issuer use it); tests of the content
    binding and of the C-06 pass check do not need a classifier call, so they mint directly. This
    lives under ``tests/`` only.
    """
    from martes.llm import gate

    return gate.GatePass(
        run_id=run_id, payload=tuple(payload), fixtures=tuple(fixtures), _mint=gate._MINT
    )


@contextmanager
def clean_registry() -> Iterator[None]:
    """Each test starts and ends with an empty process-wide exact-value registry."""

    def clear() -> None:
        registry = secret_registry()
        for name in registry.variables:
            registry.register(name, "")

    clear()
    try:
        yield
    finally:
        clear()


Scenario = Callable[[DaemonClient, "LoopbackDaemon"], Awaitable[None]]


class Engine:
    """One test's inputs: tmp dir, policy, audit writer and database."""

    def __init__(
        self, tmp: Path, policy: EgressPolicy, audit: AuditWriter, database: Database
    ) -> None:
        self.tmp, self.policy, self.audit, self.database = tmp, policy, audit, database

    def config(self, daemon: LoopbackDaemon, **site: Any) -> LoadedConfig:
        return load_site(self.tmp, daemon.url, site_text(data_dir=self.tmp / "data", **site))

    async def start(self, daemon: LoopbackDaemon, **site: Any) -> DaemonClient:
        return await DaemonClient.start(
            self.config(daemon, **site),
            policy=self.policy,
            audit=self.audit,
            database=self.database,
        )

    def run(self, scenario: Scenario, daemon: LoopbackDaemon | None = None, **site: Any) -> Any:
        async def main() -> LoopbackDaemon:
            async with daemon or LoopbackDaemon() as listener:
                client = await self.start(listener, **site)
                try:
                    await scenario(client, listener)
                finally:
                    await client.aclose()
                return listener

        return asyncio.run(main())

    def rows(self) -> list[Any]:
        return read_llm_calls(self.database)
