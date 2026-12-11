"""Shared helpers for the S-12b offline tests (unique basename; imported by the tests)."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence

import httpx2
import pytest

from proving.runner.compose import CommandResult

REAL_DAEMON_PORT = 11434
RUN_ID = "testinfrarun1"
PUBLIC_IP = "93.184.215.14"  # a global address; never connected to (the inner is in process)


class WireLog:
    """An in-process wire layer: records each hop and answers with ``respond``."""

    def __init__(self, respond: Callable[[httpx2.Request], httpx2.Response]) -> None:
        self.requests: list[httpx2.Request] = []
        self._respond = respond
        self.transport = httpx2.MockTransport(self._handle)

    def _handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return self._respond(request)


def install_wire(monkeypatch: pytest.MonkeyPatch, transport: object, wire: WireLog) -> None:
    """Answer ``transport``'s wire hops in process (every C-04 rule still runs before)."""
    monkeypatch.setattr(transport, "_inner_for", lambda _key: wire.transport)


def image_id(char: str) -> str:
    return "sha256:" + char * 64


class FakeDocker:
    """A docker CLI stand-in with a local tag table; nothing is executed.

    ``tags`` maps each image reference to its id (absent: not present). ``image ls <ref>``
    answers from it. ``effects`` maps a predicate over argv to a callable run when a matching
    command executes (for example, a ``compose run`` that re-tags the engine, as in D4).
    ``answers`` maps a predicate to ``(returncode, stdout, stderr)``.

    ``images`` maps an image id to its ``docker image inspect`` document (without ``Id``).
    ``image inspect <ref or id>`` answers from it, with exit 1 when absent. ``tag <id> <ref>``
    points ``ref`` at ``id`` when the image exists, and exits 1 otherwise.
    """

    def __init__(self, tags: dict[str, str] | None = None) -> None:
        self.tags: dict[str, str] = dict(tags or {})
        self.calls: list[tuple[str, ...]] = []
        self.envs: list[dict[str, str]] = []
        self.inputs: list[bytes | None] = []
        self.effects: list[tuple[Callable[[tuple[str, ...]], bool], Callable[[], None]]] = []
        self.answers: list[tuple[Callable[[tuple[str, ...]], bool], tuple[int, bytes, bytes]]] = []
        self.images: dict[str, dict[str, object]] = {}

    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        *,
        input: bytes | None = None,  # noqa: A002
    ) -> CommandResult:
        call = tuple(argv)
        self.calls.append(call)
        self.envs.append(dict(env))
        self.inputs.append(input)
        if call[1:3] == ("image", "ls"):
            found = self.tags.get(call[-1])
            out = (found + "\n").encode() if found else b""
            return CommandResult(call, 0, out, b"", 0.0, 0.0)
        for predicate, effect in self.effects:
            if predicate(call):
                effect()
        for predicate, (code, out, err) in self.answers:
            if predicate(call):
                return CommandResult(call, code, out, err, 0.0, 0.0)
        if call[1:3] == ("image", "inspect"):
            ident = call[-1] if call[-1].startswith("sha256:") else self.tags.get(call[-1])
            if ident is None or ident not in self.images:
                return CommandResult(call, 1, b"[]\n", b"No such image\n", 0.0, 0.0)
            doc = {"Id": ident, **self.images[ident]}
            return CommandResult(call, 0, (json.dumps([doc]) + "\n").encode(), b"", 0.0, 0.0)
        if call[1] == "tag":
            if call[2] not in self.images:
                return CommandResult(call, 1, b"", b"No such image\n", 0.0, 0.0)
            self.tags[call[3]] = call[2]
            return CommandResult(call, 0, b"", b"", 0.0, 0.0)
        return CommandResult(call, 0, b"", b"", 0.0, 0.0)

    def non_image_calls(self) -> list[tuple[str, ...]]:
        return [c for c in self.calls if c[1:3] != ("image", "ls")]

    def tag_calls(self) -> list[tuple[str, str]]:
        return [(c[2], c[3]) for c in self.calls if c[1] == "tag"]

    def image_checks(self) -> list[str]:
        return [c[-1] for c in self.calls if c[1:3] == ("image", "ls")]


def image_document(
    layers: tuple[str, ...],
    *,
    user: str = "10001:10001",
    env: tuple[str, ...] = ("PATH=/usr/local/bin:/usr/bin", "PYTHONDONTWRITEBYTECODE=1"),
    workdir: str = "/opt/martes",
    entrypoint: tuple[str, ...] = ("python", "-m", "martes.obs.fdfilter", "--"),
    created: str = "2026-11-28T00:00:00Z",
    cmd: tuple[str, ...] | None = None,
) -> dict[str, object]:
    """A ``docker image inspect`` document (no ``Id``), with the fields ``content/1`` reads
    plus the volatile ones it must ignore (``Created``, ``History``-like ``Metadata``)."""
    return {
        "RepoTags": [],
        "Created": created,
        "Metadata": {"LastTagTime": created},
        "Os": "linux",
        "Architecture": "arm64",
        "Config": {
            "User": user,
            "Env": list(env),
            "WorkingDir": workdir,
            "Entrypoint": list(entrypoint),
            "Cmd": None if cmd is None else list(cmd),
            "Labels": None,
        },
        "RootFS": {"Type": "layers", "Layers": list(layers)},
    }
