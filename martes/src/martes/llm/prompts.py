"""The C-06 prompt registry (design T-3 C-06: "prompt registry (id, version, sha256)").

The versioned templates and their index live in ``martes/prompts/`` (``index.json``, schema
``martes.prompt-index/1``). The registry reads the index, checks its closed shape, reads each
template from the package, and checks the template's SHA-256 against the index. Each template
names a contract in ``martes.contracts.CONTRACTS``. Any failure fails closed with
``ConfigInvalid("prompts.index")`` (exit 6).

The ``(id, version, sha256)`` triple is what the LLM-call ledger records for every chat call
(DoD 3). A template never contains request text: per-call input goes in the user message.

Only the package's templates are bound to a remote-role request (S28-14): ``PromptRegistry`` is
built only by ``load_prompt_registry`` (``is_package`` only for the package's own root), and
``package_template`` returns the package's own template for a template that equals it, or
``None``. ``LedgeredModel`` binds that, never the caller's instance.

The classifier's policy text is a template too (S-40; ``prompts/classifier/policy.md``, role
``classifier``), and the M2 research loop registers its templates (S-89) with role ``research``,
flat beside the index root or under ``research/`` and ``research/angles/``. The path's
subdirectory forms are closed — flat, ``classifier/``, ``research/`` or ``research/angles/`` —
and the roles are closed to ``martes``, ``ingestion``, ``classifier`` and ``research``: any other
subdirectory, role or path form still fails the whole index closed.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from importlib.resources import files
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from martes.config import ConfigInvalid
from martes.contracts import CONTRACTS, ContractModel
from martes.obs.schema import parse_json_strict

__all__ = [
    "INDEX_FILE",
    "INDEX_SCHEMA",
    "PromptRegistry",
    "PromptTemplate",
    "load_prompt_registry",
    "package_prompt_registry",
    "package_template",
]

INDEX_FILE: Final = "index.json"
INDEX_SCHEMA: Final = "martes.prompt-index/1"
_KEY: Final = "prompts.index"
_MAX_TEMPLATE_BYTES: Final = 256 * 1024
_ISSUED: Final = object()


class _Prompt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str = Field(pattern=r"^martes\.prompt\.[a-z][a-z_]*$", max_length=128)
    version: str = Field(pattern=r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$", max_length=32)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    path: str = Field(
        pattern=r"^(?:(?:research/angles|research|classifier)/)?[a-z][a-z_]*\.md$", max_length=128
    )
    contract_id: str = Field(pattern=r"^martes\.[a-z][a-z_]*/\d+$")
    role: Literal["martes", "ingestion", "classifier", "research"]
    modality: Literal["text", "vision"]
    taint: Literal["tainted", "untainted"]
    input_format: str = Field(pattern=r"^martes\.prompt_input\.[a-z][a-z_]*/\d+$")
    fixture_prefix: str = Field(pattern=r"^contracts\.[a-z][a-z_]*\.$")
    intent: str = Field(min_length=1, max_length=200)


class _Index(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    schema_: Literal["martes.prompt-index/1"] = Field(alias="schema")
    prompts: list[_Prompt] = Field(min_length=1)


@dataclass(frozen=True)
class PromptTemplate:
    """One verified template: its ledger triple, its text and its contract."""

    prompt_id: str
    version: str
    sha256: str
    text: str = field(repr=False)
    contract_id: str
    contract: type[ContractModel]
    role: str
    modality: Literal["text", "vision"]
    taint: Literal["tainted", "untainted"]

    @property
    def step(self) -> str:
        """The step name used in typed-output errors: the contract's name (``query_spec``)."""
        return self.contract_id.removeprefix("martes.").split("/", 1)[0]


class PromptRegistry:
    """The verified templates, by id. Built only by ``load_prompt_registry``."""

    def __init__(
        self,
        templates: Mapping[str, PromptTemplate],
        *,
        package: bool = False,
        _issuer: object = None,
    ) -> None:
        if _issuer is not _ISSUED:
            raise TypeError("a PromptRegistry comes only from load_prompt_registry")
        self._templates: Mapping[str, PromptTemplate] = MappingProxyType(dict(templates))
        self._package = package is True

    @property
    def is_package(self) -> bool:
        """True for the package's own registry (``load_prompt_registry()`` with no root)."""
        return self._package

    def __contains__(self, prompt_id: object) -> bool:
        return prompt_id in self._templates

    def ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._templates))

    def get(self, prompt_id: str) -> PromptTemplate:
        try:
            return self._templates[prompt_id]
        except KeyError:
            raise KeyError("no prompt with this id in the registry") from None


def _invalid(reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(_KEY, layer="package", reason_code=reason_code)


def _read(node: Traversable) -> bytes:
    try:
        if not node.is_file():
            raise _invalid("prompt_file_missing")
        data = node.read_bytes()
    except OSError:
        raise _invalid("prompt_file_unreadable") from None
    if len(data) > _MAX_TEMPLATE_BYTES:
        raise _invalid("prompt_file_too_large")
    return data


def load_prompt_registry(root: Traversable | None = None) -> PromptRegistry:
    """Read and verify the prompt index and every template under ``root`` (default: package)."""
    base = files("martes.prompts") if root is None else root
    try:
        index = _Index.model_validate(parse_json_strict(_read(base.joinpath(INDEX_FILE)).decode()))
    except (UnicodeDecodeError, ValueError, ValidationError):
        raise _invalid("prompt_index_invalid") from None
    templates: dict[str, PromptTemplate] = {}
    for entry in index.prompts:
        if entry.id in templates:
            raise _invalid("prompt_id_duplicate")
        contract = CONTRACTS.get(entry.contract_id)
        if contract is None:
            raise _invalid("prompt_contract_unknown")
        data = _read(base.joinpath(entry.path))
        if hashlib.sha256(data).hexdigest() != entry.sha256:
            raise _invalid("prompt_sha256_mismatch")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise _invalid("prompt_not_utf8") from None
        templates[entry.id] = PromptTemplate(
            prompt_id=entry.id,
            version=entry.version,
            sha256=entry.sha256,
            text=text,
            contract_id=entry.contract_id,
            contract=contract,
            role=entry.role,
            modality=entry.modality,
            taint=entry.taint,
        )
    return PromptRegistry(templates, package=root is None, _issuer=_ISSUED)


@lru_cache(maxsize=1)
def package_prompt_registry() -> PromptRegistry:
    """The package's prompt registry, loaded and verified once per process."""
    return load_prompt_registry()


def package_template(prompt: object) -> PromptTemplate | None:
    """The package's own template equal to ``prompt`` (exact type), or ``None``."""
    if type(prompt) is not PromptTemplate or type(prompt.prompt_id) is not str:
        return None
    registry = package_prompt_registry()
    if prompt.prompt_id not in registry:
        return None
    known = registry.get(prompt.prompt_id)
    return known if known == prompt else None
