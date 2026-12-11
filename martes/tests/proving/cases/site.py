"""Test configuration layers: the site TOML a live case runs with (plan S-13; PT-5 (f), F-31, F-34).

**The base site layer is generated per run** (PT-0 live attempt, fixL1; ``LiveHarness.base_site``).
Nothing outside the harness has to supply it:

* the container profile (``deployment.profile = "container"``), the package's container data
  directory (``deployment.data_dir = "/var/lib/martes"``) and ``log_level = "info"``;
* the plan's role tags (``PLAN_ROLE_TAGS``): ``deepseek-v4.1-flash:cloud`` for ``martes`` and
  ``helpers`` (CP-U1), ``glm-5.3-flash:cloud`` for ``ingestion``, ``embeddinggemma-2:270m`` for
  ``embedding``; the classifier is not configured at M0 (pending user decision);
* each configured local role's digest, as the daemon lists it **now**: one ``GET /api/tags``
  through the product's daemon zone, in the engine (``engine/prog_site_tags.py``), on a
  bootstrap layer without the local roles (a local role without its pin is refused at registry
  build, ``digest_pin_missing``). A digest is filled only when the tag is listed, not remote and
  64 hex; otherwise it is left unset and the run record says why.

If ``MARTES_SITE_CONFIG`` names a file in the host environment (``python -m proving.runner live
--site``), that file is the starting point instead of an empty layer: what it sets is kept, and
the harness fills only what it lacks (``fill_base``, ``with_local_digests``). Either way the run
record carries ``site-base``: the source, every key filled and from where, and the digest
observed. The layer holds no credential: C-01 reads credentials from the environment only, and
refuses a credential-looking key in a layer.

A case derives its **test layer** from the base by dotted-key overrides
(``{"models.embedding.digest": "sha256:..."}``; ``None`` removes a key), writes it under the
run's staging directory (``write_layer``), and passes that path as ``MARTES_SITE_CONFIG`` to the
engine (``harness``), or as ``ConfigSources(site_path=...)`` inside the test-runner. Each written
layer is a new file, never an overwrite.

``dumps`` writes the TOML subset C-01's site keys use (strings, integers, booleans, lists of
strings, nested tables) and refuses anything else, so a layer is never written in a form C-01
would read differently. ``loads`` is ``tomllib``.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

__all__ = [
    "CONTAINER_DATA_DIR",
    "CONTAINER_PROFILE",
    "LOCAL_ROLES",
    "PLAN_ROLE_TAGS",
    "SITE_ENV",
    "LayerRefused",
    "bootstrap_of",
    "fill_base",
    "preflight_bases",
    "local_role_tags",
    "supplied_layer",
    "with_local_digests",
    "dumps",
    "loads",
    "with_overrides",
    "write_layer",
]

SITE_ENV: Final = "MARTES_SITE_CONFIG"
_BARE_KEY: Final = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)


class LayerRefused(ValueError):
    """A layer the writer will not produce (names a key, never a value)."""


def loads(text: str) -> dict[str, Any]:
    return tomllib.loads(text)


CONTAINER_PROFILE: Final = "container"
CONTAINER_DATA_DIR: Final = "/var/lib/martes"
LOG_LEVEL: Final = "info"
_DEEPSEEK: Final = "deepseek-v4.1-flash:cloud"
PLAN_ROLE_TAGS: Final = MappingProxyType(
    {
        "martes": _DEEPSEEK,
        "helpers": _DEEPSEEK,
        "ingestion": "glm-5.3-flash:cloud",
        "embedding": "embeddinggemma-2:270m",
    }
)
"""The plan's role tags (G1 card; CP-U1; amendment 1). The classifier is not configured at M0."""
LOCAL_ROLES: Final = ("embedding", "classifier")
_HEX64: Final = re.compile(r"(sha256:)?[0-9a-f]{64}", re.ASCII)


def supplied_layer(environ: Mapping[str, str] | None = None) -> dict[str, Any] | None:
    """The layer named by ``MARTES_SITE_CONFIG``, if set (the runner's ``--site``); else None."""
    env = os.environ if environ is None else environ
    path = env.get(SITE_ENV)
    if not path:
        return None
    return loads(Path(path).read_text(encoding="utf-8"))


def _get(doc: Mapping[str, Any], dotted: str) -> Any:
    node: Any = doc
    for part in dotted.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return None
        node = node[part]
    return node


def fill_base(start: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """``start`` with the profile, data directory, log level and plan role tags it lacks; the
    second value names every key filled."""
    defaults: dict[str, Any] = {
        "log_level": LOG_LEVEL,
        "deployment.profile": CONTAINER_PROFILE,
        "deployment.data_dir": CONTAINER_DATA_DIR,
    }
    defaults.update({f"models.{role}.tag": tag for role, tag in PLAN_ROLE_TAGS.items()})
    missing = {key: value for key, value in defaults.items() if _get(start, key) is None}
    return with_overrides(start, missing), sorted(missing)


def preflight_bases() -> list[dict[str, Any]]:
    """The base layers a leg's layer variants are round-tripped over in ``--preflight`` (T1): an
    empty layer (a scientist layer), the plan base as ``LiveHarness.base_site`` builds it (no
    classifier at M0) with a placeholder embedding pin, and the same with a classifier."""
    pin = "sha256:" + "0" * 64
    plan = with_overrides(fill_base({})[0], {"models.embedding.digest": pin})
    classified = with_overrides(
        plan, {"models.classifier.tag": "preflight-classifier:1", "models.classifier.digest": pin}
    )
    return [{}, plan, classified]


def local_role_tags(doc: Mapping[str, Any]) -> dict[str, str]:
    """The tag of each configured local role (``embedding``, ``classifier``)."""
    tags: dict[str, str] = {}
    for role in LOCAL_ROLES:
        tag = _get(doc, f"models.{role}.tag")
        if isinstance(tag, str) and tag:
            tags[role] = tag
    return tags


def bootstrap_of(doc: Mapping[str, Any]) -> dict[str, Any]:
    """``doc`` without its local roles: the layer the base layer's model-list read runs on."""
    return with_overrides(doc, {f"models.{role}": None for role in LOCAL_ROLES})


def with_local_digests(
    doc: Mapping[str, Any], observed: Mapping[str, str | None]
) -> tuple[dict[str, Any], list[str]]:
    """``doc`` with each local role's observed digest where it sets none (``sha256:<hex>``)."""
    fills: dict[str, Any] = {}
    for role, digest in observed.items():
        key = f"models.{role}.digest"
        if _get(doc, key) is None and isinstance(digest, str) and _HEX64.fullmatch(digest):
            fills[key] = digest if digest.startswith("sha256:") else f"sha256:{digest}"
    return with_overrides(doc, fills), sorted(fills)


def with_overrides(base: Mapping[str, Any], overrides: Mapping[str, Any]) -> dict[str, Any]:
    """A deep copy of ``base`` with dotted-key ``overrides`` applied (``None`` removes a key).

    A removal never creates a table: removing a key whose parent table is absent is a no-op
    (T1: ``models.classifier.tag`` on a layer with no classifier). A table a removal leaves empty
    is removed too, because ``dumps`` writes no empty table and the layer must round-trip."""
    out: dict[str, Any] = json.loads(json.dumps(base))
    for dotted, value in overrides.items():
        parts = dotted.split(".")
        if not all(_BARE_KEY.fullmatch(p) for p in parts):
            raise LayerRefused(f"override key {dotted!r} is not a dotted bare key")
        if value is None:
            _remove(out, parts, dotted)
            continue
        table = out
        for part in parts[:-1]:
            nxt = table.setdefault(part, {})
            if not isinstance(nxt, dict):
                raise LayerRefused(f"override key {dotted!r} crosses a value")
            table = nxt
        table[parts[-1]] = value
    return out


def _remove(root: dict[str, Any], parts: list[str], dotted: str) -> None:
    path: list[dict[str, Any]] = [root]
    for part in parts[:-1]:
        nxt = path[-1].get(part)
        if nxt is None:
            return
        if not isinstance(nxt, dict):
            raise LayerRefused(f"override key {dotted!r} crosses a value")
        path.append(nxt)
    path[-1].pop(parts[-1], None)
    for depth in range(len(path) - 1, 0, -1):
        if path[depth]:
            break
        path[depth - 1].pop(parts[depth - 1], None)


def _scalar(key: str, value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        if any(ord(ch) < 0x20 for ch in value):
            raise LayerRefused(f"{key}: control character in a string")
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return "[" + ", ".join(_scalar(key, v) for v in value) + "]"
    raise LayerRefused(f"{key}: only strings, integers, booleans and string lists are written")


def _table(prefix: str, table: Mapping[str, Any], lines: list[str]) -> None:
    scalars = [(k, v) for k, v in table.items() if not isinstance(v, Mapping)]
    tables = [(k, v) for k, v in table.items() if isinstance(v, Mapping)]
    if prefix and scalars:
        lines.append(f"[{prefix}]")
    for key, value in scalars:
        if _BARE_KEY.fullmatch(key) is None:
            raise LayerRefused(f"{prefix}.{key}: not a bare key")
        lines.append(f"{key} = {_scalar(f'{prefix}.{key}' if prefix else key, value)}")
    if prefix and scalars:
        lines.append("")
    for key, value in tables:
        if _BARE_KEY.fullmatch(key) is None:
            raise LayerRefused(f"{prefix}.{key}: not a bare key")
        _table(f"{prefix}.{key}" if prefix else key, value, lines)


def dumps(layer: Mapping[str, Any]) -> str:
    lines: list[str] = ["# martes proving test layer (written by proving.cases.site)"]
    _table("", layer, lines)
    text = "\n".join(lines).rstrip("\n") + "\n"
    if loads(text) != json.loads(json.dumps(layer)):
        raise LayerRefused("layer does not round-trip")
    return text


def write_layer(layer: Mapping[str, Any], path: Path) -> Path:
    """Write ``layer`` as a new file at ``path`` (never an overwrite); mode 0644."""
    text = dumps(layer)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path
