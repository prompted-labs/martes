"""The C-06 role registry (design T-3 C-06; T-4 "The daemon (one endpoint, four roles)").

Each role has a package-coded class and bound path; the site layer supplies its tag and, for a
local role, the pinned digest (``models.<role>.tag``, ``models.<role>.digest``; C-01):

==========  =======  ====================  ==========================================
role        class    path                  notes
==========  =======  ====================  ==========================================
martes      remote   /v1/chat/completions  the deepseek ``:cloud`` tag
helpers     remote   /v1/chat/completions  the deepseek ``:cloud`` tag
ingestion   remote   /v1/chat/completions  ``glm-5.3-flash:cloud``
embedding   local    /api/embed            pinned digest
classifier  local    /v1/systemone         the decision route (G1a6 §2.2); not
                                           configured by the package layer
==========  =======  ====================  ==========================================

Building the registry is static (no daemon call). It refuses, fail closed:

* a tag no C-06 record can hold. Every call is recorded in the LLM-call ledger, and a local
  role's identity change in the C-22 audit chain; the audit ``model_tag`` form (a lowercase
  Ollama name with an optional ``:tag``, no namespace) is the strictest of the three record forms
  (audit, ledger, ``martes.log/1``), so every role's tag must fit it (``ConfigInvalid``);
* a local role with a remote-backed name form (``ConfigLocked("models.<role>")``);
* a local role without a digest pin, or with a pin that is not a full SHA-256
  (``ConfigLocked("models.<role>")`` / ``ConfigInvalid("models.<role>.digest")``);
* one tag in two roles of different classes (the ``daemon`` zone binds each tag to one class).

A tag is kept as the daemon lists it: a name with no ``:tag`` is listed as ``<name>:latest``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from martes.audit import ModelTagField
from martes.config import LOCAL_ROLES, ROLES, ConfigInvalid, ConfigLocked, Snapshot
from martes.egress import RoleClass

__all__ = [
    "CHAT_PATH",
    "CLASSIFIER_PENDING",
    "EMBED_PATH",
    "PROMPT_PINNED_SETTINGS",
    "PROMPT_ROLE_BINDINGS",
    "ROLE_SPECS",
    "REMOTE_PINNED_SETTINGS",
    "RoleBinding",
    "RoleRegistry",
    "RoleSpec",
    "SYSTEMONE_PATH",
    "build_registry",
    "full_tag",
    "normalize_digest",
    "remote_name_form",
]

CHAT_PATH: Final = "/v1/chat/completions"
EMBED_PATH: Final = "/api/embed"
SYSTEMONE_PATH: Final = "/v1/systemone"
CLASSIFIER_PENDING: Final = "not configured — pending user decision"
_LATEST: Final = ":latest"
_DIGEST: Final = re.compile(r"(?:sha256:)?([0-9a-fA-F]{64})")
_RECORDABLE: Final = ModelTagField()

Locality = Literal["remote", "local"]
CallKind = Literal["chat", "embed", "decision"]


@dataclass(frozen=True)
class RoleSpec:
    """A role's package-coded shape: its class, the C-04 zone class, its path and call kind."""

    name: str
    locality: Locality
    zone_class: RoleClass
    path: str
    call_kind: CallKind


ROLE_SPECS: Final[Mapping[str, RoleSpec]] = MappingProxyType(
    {
        "martes": RoleSpec("martes", "remote", "remote", CHAT_PATH, "chat"),
        "helpers": RoleSpec("helpers", "remote", "remote", CHAT_PATH, "chat"),
        "ingestion": RoleSpec("ingestion", "remote", "remote", CHAT_PATH, "chat"),
        "embedding": RoleSpec("embedding", "local", "embedding", EMBED_PATH, "embed"),
        "classifier": RoleSpec("classifier", "local", "classifier", SYSTEMONE_PATH, "decision"),
    }
)
# The prompt registry's ``role`` is a domain label (martes / ingestion / classifier / research);
# the C-06 role is a model binding. They coincide for three of the four prompt roles and diverge
# for ``research``, whose one binding is ``helpers`` — the research class's only model role
# (C-08). A prompt role absent here rides a binding of its own name (S-97b).
PROMPT_ROLE_BINDINGS: Final[Mapping[str, str]] = MappingProxyType({"research": "helpers"})
# FU-M0-24: each remote role's model settings are pinned to fixed values. ``temperature`` and
# ``seed`` ride every request as these values and a request that sets either to any other value
# is refused (``pass_content_setting_pinned``); ``think`` and ``tool_choice`` are pinned to
# unset, which the default-deny settings check already enforces (no such key is allowed). The
# seed is the pinned product constant carried from FU-M0-24's original value; the setting is
# remote-only now (the classifier head ignores sampler options, G1a6 section 2.2). The
# small-number side channel that fixed values leave is the accepted, ledger-visible residual
# (FU-M0-48).
REMOTE_PINNED_SETTINGS: Final[Mapping[str, int | float]] = MappingProxyType(
    {"temperature": 0.0, "seed": 20261129}
)
# A prompt whose document can be an entire long paper pins the
# model's reasoning effort. GLM-5.3 always reasons and cannot have thinking disabled, but it
# accepts ``low|high|max`` effort; at the default it spent every output budget on reasoning over
# a 331,756-token ontology document and never answered (three 600 s daemon timeouts). The pin is
# prompt-scoped, never caller-supplied: the settings guard admits the key only for a prompt in
# this table, and only at the pinned value. The ids are literals here so this module keeps no
# dependency on the ontology stage; a test asserts they equal that stage's constants.
PROMPT_PINNED_SETTINGS: Final[Mapping[tuple[str, str], Mapping[str, str]]] = MappingProxyType(
    {
        ("ingestion", "martes.prompt.ontology_terms"): MappingProxyType(
            {"openai_reasoning_effort": "low"}
        ),
        ("ingestion", "martes.prompt.ontology_assertions"): MappingProxyType(
            {"openai_reasoning_effort": "low"}
        ),
    }
)

if set(ROLE_SPECS) != set(ROLES) or {r for r, s in ROLE_SPECS.items() if s.locality == "local"} != (
    set(LOCAL_ROLES)
):
    raise RuntimeError("the C-06 role registry and the C-01 role names disagree")
if any(
    name not in ROLE_SPECS or ROLE_SPECS[name].locality != "remote"
    for name in PROMPT_ROLE_BINDINGS.values()
):
    raise RuntimeError("a prompt-role binding is not a remote C-06 role")


def full_tag(tag: str) -> str:
    """``tag`` as the daemon lists it: ``<name>:latest`` when it names no ``:tag``."""
    last = tag.rsplit("/", 1)[-1]
    return tag if ":" in last else tag + _LATEST


def normalize_digest(value: str) -> str | None:
    """A digest as 64 lowercase hex (an optional ``sha256:`` prefix dropped), else ``None``."""
    match = _DIGEST.fullmatch(value.strip()) if isinstance(value, str) else None
    return match.group(1).lower() if match else None


def remote_name_form(name: str, suffixes: tuple[str, ...]) -> bool:
    """True if ``name`` has a remote-backed name form (design T-4 check 4 (c)).

    The name is tested as given, without its ``:latest`` default, and as its name part alone,
    so that ``x-cloud`` and ``x-cloud:latest`` are both caught.
    """
    low = name.lower()
    forms = {low, low.removesuffix(_LATEST), low.rsplit(":", 1)[0]}
    return any(form.endswith(suffixes) for form in forms if form)


@dataclass(frozen=True)
class RoleBinding:
    """One role in the effective configuration."""

    spec: RoleSpec
    tag: str | None
    digest_pin: str | None
    layer: str

    @property
    def role(self) -> str:
        return self.spec.name

    @property
    def pinned_settings(self) -> Mapping[str, int | float]:
        """The fixed model settings of a remote role (empty for a local role; FU-M0-24)."""
        return REMOTE_PINNED_SETTINGS if self.spec.locality == "remote" else MappingProxyType({})

    @property
    def configured(self) -> bool:
        return self.tag is not None

    @property
    def status(self) -> str:
        """The role's status line (design T-4)."""
        if self.configured:
            return "configured"
        if self.spec.name == "classifier":
            return CLASSIFIER_PENDING
        return "not configured"


@dataclass(frozen=True)
class RoleRegistry:
    """Every role, with the remote-backed name forms in force (package plus site additions)."""

    bindings: Mapping[str, RoleBinding]
    remote_name_suffixes: tuple[str, ...]

    def binding(self, role: str) -> RoleBinding:
        try:
            return self.bindings[role]
        except KeyError:
            raise KeyError("no such role in the C-06 role registry") from None

    def configured(self, locality: Locality | None = None) -> tuple[RoleBinding, ...]:
        return tuple(
            b
            for b in self.bindings.values()
            if b.configured and (locality is None or b.spec.locality == locality)
        )

    def zone_role_tags(self) -> dict[str, RoleClass]:
        """The ``daemon`` zone's tag-to-class table (``DaemonZone.role_tags``)."""
        return {b.tag: b.spec.zone_class for b in self.bindings.values() if b.tag is not None}


def _text_or_none(snapshot: Snapshot, key: str) -> tuple[str | None, str]:
    entry = snapshot.entries.get(key)
    if entry is None:
        return None, "package"
    value = entry.value
    if value is not None and not isinstance(value, str):
        raise ConfigInvalid(key, layer=entry.layer, reason_code="value_invalid")
    return value, entry.layer


def _suffixes(snapshot: Snapshot) -> tuple[str, ...]:
    value = snapshot.value("role_class.remote_name_suffixes")
    if not isinstance(value, tuple) or not value or not all(isinstance(s, str) for s in value):
        raise ConfigInvalid(
            "role_class.remote_name_suffixes", layer="package", reason_code="value_invalid"
        )
    return tuple(s.lower() for s in value)


def _binding(spec: RoleSpec, snapshot: Snapshot, suffixes: tuple[str, ...]) -> RoleBinding:
    raw, layer = _text_or_none(snapshot, f"models.{spec.name}.tag")
    if raw is None:
        return RoleBinding(spec, None, None, layer)
    tag = full_tag(raw)
    try:
        _RECORDABLE.check(tag)
    except (TypeError, ValueError):
        raise ConfigInvalid(
            f"models.{spec.name}.tag", layer=layer, reason_code="tag_not_recordable"
        ) from None
    if spec.locality == "remote":
        return RoleBinding(spec, tag, None, layer)
    if remote_name_form(raw, suffixes) or remote_name_form(tag, suffixes):
        raise ConfigLocked(f"models.{spec.name}", layer=layer, reason_code="remote_name_form")
    pin_text, pin_layer = _text_or_none(snapshot, f"models.{spec.name}.digest")
    if pin_text is None:
        raise ConfigLocked(f"models.{spec.name}", layer=layer, reason_code="digest_pin_missing")
    pin = normalize_digest(pin_text)
    if pin is None:
        raise ConfigInvalid(
            f"models.{spec.name}.digest", layer=pin_layer, reason_code="digest_pin_invalid"
        )
    return RoleBinding(spec, tag, pin, layer)


def build_registry(snapshot: Snapshot) -> RoleRegistry:
    """The role registry for one engine start (static checks only; see the module docstring)."""
    suffixes = _suffixes(snapshot)
    bindings = {name: _binding(spec, snapshot, suffixes) for name, spec in ROLE_SPECS.items()}
    classes: dict[str, RoleClass] = {}
    for binding in bindings.values():
        if binding.tag is None:
            continue
        known = classes.setdefault(binding.tag, binding.spec.zone_class)
        if known != binding.spec.zone_class:
            raise ConfigLocked(
                f"models.{binding.role}", layer=binding.layer, reason_code="tag_role_class_conflict"
            )
    return RoleRegistry(MappingProxyType(bindings), suffixes)
