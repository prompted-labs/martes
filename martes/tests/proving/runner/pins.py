"""The S-14p image pins and the guard that makes them hold for a whole session (D4).

**The pins file** (``MARTES_PROVING_PINS``). A JSON object mapping each image kind (``engine``,
``test_runner``, ``otlp_receiver``) to its local image id, ``sha256:<64 hex>``. It is the same
format ``proving.cases.harness.ImagePins`` reads: ``engine`` and ``test_runner`` are required,
and ``otlp_receiver`` is optional. Only ``python -m proving.runner build --step S-14p`` writes
it, from the ids it observes right after building, so the pin and the build cannot drift.

**Identity (L4).** Each pinned image has two identity forms, and a v2 pins file records both
(``identity_form: "image_id+content/1"``):

* the **image id** (``sha256:...``). Under the containerd image store this host uses, it is
  the manifest-list digest. It covers the config digest and every layer, so it changes with
  any content change. It is also the form the guard compares, which keeps the guard as strict
  as before. It is not reproducible across rebuilds;
* the **content digest** (``content/1``). This is the sha256 of a canonical JSON of what the
  image runs:

  * its config fields ``Entrypoint``, ``Cmd``, ``User``, ``Env`` (names and values),
    ``WorkingDir``, ``ExposedPorts``, ``Volumes``, ``Labels``, ``StopSignal``,
    ``Healthcheck``, ``OnBuild``, ``Shell`` and ``ArgsEscaped``;
  * its ``Os``, ``Architecture`` and ``Variant``;
  * its ordered ``RootFS`` layer digests (diff ids).

  Build timestamps, history and attestations are left out. Two images with equal content
  digests run identically.

A re-pin uses the content digest to give an unchanged image back its previous image id (see
``python -m proving.runner build``). A pinned image is also tagged ``<repo>:pin-<n>``, so it
is never garbage-collected while results depend on it.

The v2 file keeps the flat ``kind -> image id`` keys at top level, which is the form
``proving.cases.harness.ImagePins`` reads. ``images`` adds, per kind:

* ``image_id`` and ``content``;
* ``content_first_pin``, the first pin with this content. A result recorded on image id X ran
  on content identical to every pin from ``content_first_pin`` to this one;
* ``pin_tag``;
* ``source``: ``built``, ``restored`` or ``carried``;
* ``summary``: env names, user, workdir, entrypoint, cmd and layer count, never an env value.

A v1 file (ids only, ``identity_form`` absent) still loads.

**The guard** (``PinGuard``). One guard is shared by every launcher of a proving session. A
launcher with a guard checks every compose ``run`` and ``up`` twice:

* **before:** the image id behind each pinned tag must equal its pin. Otherwise the command is
  refused with ``image_pin_mismatch`` and nothing starts;
* **after:** the ids are read again. If one changed during the command, for example because
  Compose built or re-tagged an image, the guard is breached. ``ImagePinBreach`` is raised,
  carrying the command's result. Every ``on_breach`` callback runs (the session uses one to
  mark its run record not credited). Every later ``run`` or ``up`` on any launcher of the
  session is refused with ``session_stopped``. Clean-up commands (``logs``, ``rm``, ``down``,
  ``stop``) still run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from proving.runner.errors import RunnerRefused

__all__ = [
    "CONTENT_FORM",
    "IDENTITY_FORM",
    "IMAGE_REFERENCES",
    "PINS_SCHEMA",
    "ImageContent",
    "PinDocument",
    "PinnedImage",
    "content_of",
    "load_pin_document",
    "pin_tag",
    "same_content",
    "write_pin_document",
    "PINS_ENV",
    "PIN_KINDS",
    "SERVICE_KINDS",
    "ImagePinBreach",
    "PinGuard",
    "load_pins",
    "write_pins",
]

PINS_ENV: Final = "MARTES_PROVING_PINS"
IMAGE_REFERENCES: Final = {
    "engine": "martes-engine:m0",
    "test_runner": "martes-test-runner:m0",
    "otlp_receiver": "martes-otlp-receiver:m0",
    "parser": "martes-parser:m0",
    # The derived Qdrant image (design §B.9.1); its base digest lives in deploy/qdrant/Dockerfile.
    "qdrant": "martes-qdrant:m0",
}
PIN_KINDS: Final = tuple(IMAGE_REFERENCES)
REQUIRED_KINDS: Final = ("engine", "test_runner", "qdrant")
SERVICE_KINDS: Final = {
    "engine": "engine",
    "parser": "parser",
    "qdrant": "qdrant",
    "test-runner": "test_runner",
    "otlp-receiver": "otlp_receiver",
}
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
PINS_SCHEMA: Final = "martes.proving-pins/2"
IDENTITY_FORM: Final = "image_id+content/1"
CONTENT_FORM: Final = "content/1"
V2_KEYS: Final = frozenset({"pins_schema", "identity_form", "pin", "images"})
SOURCES: Final = frozenset({"built", "restored", "carried"})
CONTENT_CONFIG_FIELDS: Final = (
    "Entrypoint",
    "Cmd",
    "User",
    "Env",
    "WorkingDir",
    "ExposedPorts",
    "Volumes",
    "Labels",
    "StopSignal",
    "Healthcheck",
    "OnBuild",
    "Shell",
    "ArgsEscaped",
)
MAX_PIN: Final = 9999


def pin_tag(kind: str, pin: int) -> str:
    """``<repo>:pin-<n>``: the extra tag that keeps pin ``n``'s image from being collected."""
    if kind not in IMAGE_REFERENCES or type(pin) is not int or not 1 <= pin <= MAX_PIN:
        raise RunnerRefused("pin_tag_invalid")
    return IMAGE_REFERENCES[kind].rsplit(":", 1)[0] + f":pin-{pin}"


@dataclass(frozen=True)
class ImageContent:
    """The content identity of one image (``content/1``) and its value-free summary."""

    digest: str
    summary: Mapping[str, Any]


def content_of(inspect: object) -> ImageContent:
    """``content/1`` of one ``docker image inspect --format {{json .}}`` document."""
    if not isinstance(inspect, dict):
        raise RunnerRefused("image_inspect_invalid")
    config = inspect.get("Config") or {}
    rootfs = inspect.get("RootFS") or {}
    if not isinstance(config, dict) or not isinstance(rootfs, dict):
        raise RunnerRefused("image_inspect_invalid")
    layers = rootfs.get("Layers") or []
    if not isinstance(layers, list) or not all(
        isinstance(x, str) and _IMAGE_ID.fullmatch(x) for x in layers
    ):
        raise RunnerRefused("image_inspect_invalid", "layers")
    env = config.get("Env") or []
    if not isinstance(env, list) or not all(isinstance(x, str) for x in env):
        raise RunnerRefused("image_inspect_invalid", "env")
    canonical = {
        "form": CONTENT_FORM,
        "config": {name: config.get(name) for name in CONTENT_CONFIG_FIELDS},
        "os": inspect.get("Os"),
        "architecture": inspect.get("Architecture"),
        "variant": inspect.get("Variant"),
        "rootfs_type": rootfs.get("Type"),
        "layers": list(layers),
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    summary = {
        "env_names": sorted({item.split("=", 1)[0] for item in env}),
        "user": config.get("User"),
        "workdir": config.get("WorkingDir"),
        "entrypoint": config.get("Entrypoint"),
        "cmd": config.get("Cmd"),
        "layers": len(layers),
    }
    return ImageContent("sha256:" + hashlib.sha256(blob).hexdigest(), summary)


@dataclass(frozen=True)
class PinnedImage:
    image_id: str
    content: str
    content_first_pin: int
    pin_tag: str
    source: str
    summary: Mapping[str, Any] = field(default_factory=dict)

    def as_data(self) -> dict[str, Any]:
        return {
            "image_id": self.image_id,
            "content": self.content,
            "content_first_pin": self.content_first_pin,
            "pin_tag": self.pin_tag,
            "source": self.source,
            "summary": dict(self.summary),
        }


@dataclass(frozen=True)
class PinDocument:
    """A loaded pins file: v1 (``identity_form == "image_id"``, no pin, no images) or v2."""

    ids: Mapping[str, str]
    identity_form: str
    pin: int | None
    images: Mapping[str, PinnedImage]

    def as_data(self) -> dict[str, Any]:
        data: dict[str, Any] = dict(self.ids)
        data.update(
            pins_schema=PINS_SCHEMA,
            identity_form=self.identity_form,
            pin=self.pin,
            images={kind: image.as_data() for kind, image in sorted(self.images.items())},
        )
        return data


def _image(kind: str, value: object, pin: int) -> PinnedImage:
    if not isinstance(value, dict):
        raise RunnerRefused("image_pins_invalid", kind)
    image_id, content = value.get("image_id"), value.get("content")
    first, tag, source = value.get("content_first_pin"), value.get("pin_tag"), value.get("source")
    summary = value.get("summary", {})
    if (
        not isinstance(image_id, str)
        or _IMAGE_ID.fullmatch(image_id) is None
        or not isinstance(content, str)
        or _IMAGE_ID.fullmatch(content) is None
        or type(first) is not int
        or not 1 <= first <= pin
        or tag != pin_tag(kind, pin)
        or source not in SOURCES
        or not isinstance(summary, dict)
    ):
        raise RunnerRefused("image_pins_invalid", kind)
    return PinnedImage(image_id, content, first, tag, source, summary)


def _document(document: object) -> PinDocument:
    if not isinstance(document, dict):
        raise RunnerRefused("image_pins_invalid")
    ids = _check({k: v for k, v in document.items() if k not in V2_KEYS})
    extras = set(document) & V2_KEYS
    if not extras:
        return PinDocument(ids, "image_id", None, {})
    if extras != V2_KEYS or document["pins_schema"] != PINS_SCHEMA:
        raise RunnerRefused("image_pins_invalid", "schema")
    if document["identity_form"] != IDENTITY_FORM:
        raise RunnerRefused("image_pins_invalid", "identity_form")
    pin = document["pin"]
    if type(pin) is not int or not 1 <= pin <= MAX_PIN:
        raise RunnerRefused("image_pins_invalid", "pin")
    raw = document["images"]
    if not isinstance(raw, dict) or set(raw) != set(ids):
        raise RunnerRefused("image_pins_invalid", "images")
    images = {kind: _image(kind, raw[kind], pin) for kind in ids}
    if any(images[kind].image_id != ids[kind] for kind in ids):
        raise RunnerRefused("image_pins_invalid", "image_id_disagrees")
    return PinDocument(ids, IDENTITY_FORM, pin, images)


def load_pin_document(path: Path) -> PinDocument:
    """The whole pins file (v1 or v2); ``RunnerRefused`` on any other shape."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RunnerRefused("image_pins_unreadable") from None
    return _document(document)


def write_pin_document(path: Path, document: PinDocument) -> Path:
    """Write a v2 pins file once (never overwrite), after checking it round-trips."""
    data = document.as_data()
    checked = _document(json.loads(json.dumps(data)))
    if checked != document:
        raise RunnerRefused("image_pins_invalid", "round_trip")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
    return path


def same_content(a: PinDocument, b: PinDocument) -> dict[str, bool | None]:
    """Per kind: whether two v2 pins hold identical content (``None`` when either is v1 or
    lacks the kind). Equal image ids are identical content in any form."""
    out: dict[str, bool | None] = {}
    for kind in PIN_KINDS:
        if kind in a.ids and kind in b.ids and a.ids[kind] == b.ids[kind]:
            out[kind] = True
        elif kind in a.images and kind in b.images:
            out[kind] = a.images[kind].content == b.images[kind].content
        else:
            out[kind] = None
    return out


def _check(document: object) -> dict[str, str]:
    if not isinstance(document, dict) or set(document) - set(PIN_KINDS):
        raise RunnerRefused("image_pins_invalid")
    pins: dict[str, str] = {}
    for kind in PIN_KINDS:
        value = document.get(kind)
        if value is None:
            continue
        if not isinstance(value, str) or _IMAGE_ID.fullmatch(value) is None:
            raise RunnerRefused("image_pin_invalid", kind)
        pins[kind] = value
    if any(kind not in pins for kind in REQUIRED_KINDS):
        raise RunnerRefused("image_pins_incomplete")
    return pins


def load_pins(path: Path) -> dict[str, str]:
    """The pinned image ids in ``path`` (kind -> image id), v1 or v2; ``RunnerRefused`` on any
    other shape."""
    return dict(load_pin_document(path).ids)


def write_pins(path: Path, pins: Mapping[str, str]) -> Path:
    """Write ``pins`` once (never overwrite), after checking their shape."""
    checked = _check(dict(pins))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(checked, sort_keys=True, indent=2) + "\n")
    return path


class ImagePinBreach(RunnerRefused):
    """An image id changed while a guarded command ran; the session is stopped."""

    def __init__(self, kinds: tuple[str, ...], result: object) -> None:
        super().__init__("image_changed_during_run", ",".join(kinds))
        self.kinds = kinds
        self.result = result


class PinGuard:
    """The pins of one session, and whether the session has been stopped by a breach."""

    def __init__(self, pins: Mapping[str, str]) -> None:
        self.pins: dict[str, str] = _check(dict(pins))
        self.breached: tuple[str, ...] = ()
        self._callbacks: list[Callable[[tuple[str, ...]], None]] = []

    @classmethod
    def from_environment(cls, environ: Mapping[str, str]) -> PinGuard | None:
        named = environ.get(PINS_ENV)
        return None if not named else cls(load_pins(Path(named)))

    @property
    def stopped(self) -> bool:
        return bool(self.breached)

    def on_breach(self, callback: Callable[[tuple[str, ...]], None]) -> None:
        self._callbacks.append(callback)

    def require_running(self) -> None:
        if self.breached:
            raise RunnerRefused("session_stopped", ",".join(self.breached))

    def breach(self, kinds: tuple[str, ...]) -> None:
        self.breached = tuple(sorted(set(self.breached) | set(kinds)))
        for callback in self._callbacks:
            callback(self.breached)
