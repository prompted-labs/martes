"""The run inputs of a scored PT-10 case, and the freeze-bundle check (plan S-53a; amendment 1 § 6;
S-52a-r).

**Where the inputs come from.** The runner passes the case only ``MARTES_PROVING_EVIDENCE``, so the
verifier places ``pt10_inputs.json`` in that directory before the run. The file names, never holds,
what the case needs that the freeze bundle (S-59) and the ledger decide:

* ``freeze_bundle``: ``{"path", "sha256"}`` of ``C26v1_classifier_bundle.json`` (absent in the
  S-55 development rounds, which run before the bundle exists and are never scored);
* ``embedding_tag``: the embedding role's tag (it must be resident for G-mem and G-lat);
* ``models``: per classifier tag, the configuration labels ``T-min`` and ``T-on`` with an empty
  body for each (S-52a-r: the seam carries no options, no ``think`` and no ``format``; there is
  one configuration and the canary's recorded label, so any parameters in a configuration body
  are a stale input and refused -- the re-run inputs are re-authored for the seam, S-65a-r);
* ``p0`` (the S-65r cases only): per tag, ``status`` (``passed``, ``failed`` or ``void``),
  ``void_evidence`` (the driver's recorded reference, when ``void`` -- it must name a file of the
  classifier watched set, amendment 3 § 3.4/F-53v-06) and ``identity_events`` (the
  ``events.jsonl`` of P0's run, whose ``before`` identity event is the baseline);
* ``carry`` (S-65r only): ``{"fails": bool}``, from S-61-r;
* ``head_to_head`` (the S-65b case only, optional): ``{"primary_records": path}`` -- the
  primary's records directory, so the challenger's judge can compare both legs' records
  (amendment 1 § 5, F-53v-01);
* ``governing`` (optional): the model the product pins, default ``autotrust-jev:35b`` -- the
  single governing leg (post-freeze delta amendment 2); the old two-model designation is
  gone with the seam and the inputs file may still override the governing model.

**A scored call before the bundle is recorded is void** (amendment 1 § 6, rule 1).
``check_freeze_bundle`` refuses to start unless the bundle file exists, its sha256 equals the one
the inputs name, and the bundle's recorded values equal both what the run claims and what the run
is about to use (F-53v-02): the manifest sha256, the single governing leg's full digest, and the
shipped prompt text and wrapper sha256 (the prompt assets that still shape the seam's `state`
message). The retired assets -- the options file, the thinking configuration, the
``policy_decision_format`` schema, the per-configuration claims and the old two-model
``primary``/``challenger`` designation -- are no longer bundle-checked: they do not exist on the
seam (S-52a-r; the bundle's own re-authoring for the seam is S-59r's step and is judged then).

The ``seeds`` limb is **retired with subject** (post-freeze delta amendment 5, panel D-3 ruling A):
the seam bundle records no ``seeds`` node and the request carries no seed, so the check no longer
compares pass-sequence labels. The pass structure that limb stood for (P1-P3 at ``S1``, P4 at
``S2``) is asserted where it lives -- the run's own recorded pass starts, at
``tests/unit/pt10/test_pt10_run.py:85``. This check must never assert harness constants against
themselves: that would be vacuous.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from martes.llm.classifier import load_wrapper
from proving.cases.pt10.pins import PRIMARY_TAG
from proving.runner.errors import RunnerRefused

__all__ = [
    "INPUTS_SCHEMA",
    "CarryInput",
    "ModelInputs",
    "P0Input",
    "RunInputs",
    "WATCHED_ROOTS",
    "check_freeze_bundle",
    "load_inputs",
]

INPUTS_SCHEMA: Final = "martes.pt10.run_inputs/1"
_SHA: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_TAG: Final = re.compile(r"[a-z0-9][a-z0-9._-]*:[a-z0-9._-]+", re.ASCII)
_MAX_BYTES: Final = 1024 * 1024
P0_STATUSES: Final = ("passed", "failed", "void")
WATCHED_ROOTS: Final = (
    "martes/src/martes/",
    "martes/evals/",
    "martes/tests/proving/",
    "martes/pyproject.toml",
    "martes/uv.lock",
    "martes/deploy/",
)
"""The mechanical proxy for amendment 3 § 3.2 invariant 5's classifier watched set: the A18 path
roots (as their parent roots -- the import-closure limb makes the exact set run-dependent), the
eval sets, the proving tests, and the build inputs. A ``void_evidence`` string must name a path
inside one of these roots; a "defect" the evidence names elsewhere is not attributable to the
watched set and does not carry a void."""


def _refuse(reason: str, name: str | None = None) -> RunnerRefused:
    return RunnerRefused(reason, name)


@dataclass(frozen=True)
class ModelInputs:
    tag: str
    configs: tuple[str, ...]
    """The configuration labels the run is to use (S-52a-r: labels only; the seam has no
    variant parameters)."""


@dataclass(frozen=True)
class P0Input:
    status: str
    void_evidence: str | None
    identity_events: Path | None


@dataclass(frozen=True)
class CarryInput:
    fails: bool


@dataclass(frozen=True)
class RunInputs:
    bundle_path: Path | None
    bundle_sha256: str | None
    embedding_tag: str
    models: Mapping[str, ModelInputs]
    p0: Mapping[str, P0Input] = field(default_factory=dict)
    carry: CarryInput | None = None
    head_to_head_primary: Path | None = None
    """The primary leg's records directory, when the challenger case is to be judged
    head-to-head (amendment 1 § 5; F-53v-01)."""
    governing: str = PRIMARY_TAG
    """The model the product pins (the smoke's model): the primary unless the user decided
    otherwise (amendment 1 § 5)."""

    def model(self, tag: str) -> ModelInputs:
        try:
            return self.models[tag]
        except KeyError:
            raise _refuse("pt10_inputs_model_missing", tag) from None


def _text(value: Any, what: str) -> str:
    if type(value) is not str or not value or "\n" in value:
        raise _refuse("pt10_inputs_invalid", what)
    return value


def _model(tag: str, value: Any) -> ModelInputs:
    if _TAG.fullmatch(tag) is None or not isinstance(value, dict):
        raise _refuse("pt10_inputs_invalid", "models")
    if set(value) - {"T-min", "T-on"} or "T-min" not in value:
        raise _refuse("pt10_inputs_invalid", f"models.{tag}")
    # S-52a-r: a configuration body is the label alone. The retired ``think``/``num_predict``
    # parameters are refused, never silently ignored -- a stale input must fail loudly.
    for cid, body in value.items():
        if not isinstance(body, dict) or body:
            raise _refuse("pt10_inputs_invalid", f"config.{cid}")
    return ModelInputs(tag, tuple(sorted(value)))


def _p0(tag: str, value: Any) -> P0Input:
    if not isinstance(value, dict) or value.get("status") not in P0_STATUSES:
        raise _refuse("pt10_inputs_invalid", f"p0.{tag}")
    evidence = value.get("void_evidence")
    if value["status"] == "void" and not (type(evidence) is str and evidence.strip()):
        raise _refuse("pt10_inputs_void_without_evidence", tag)
    if value["status"] == "void" and not (type(evidence) is str and _names_watched_set(evidence)):
        # The void is the one route by which a P0 fail is set aside (amendment 3 § 3.4): its
        # evidence must attribute the fail to a defect in a file of the watched set.
        raise _refuse("pt10_inputs_void_evidence_not_watched", tag)
    events = value.get("identity_events")
    return P0Input(
        status=value["status"],
        void_evidence=evidence if type(evidence) is str else None,
        identity_events=Path(_text(events, f"p0.{tag}.identity_events")) if events else None,
    )


def _names_watched_set(evidence: str) -> bool:
    """Whether ``evidence`` names a path inside a root of the classifier watched set."""
    return any(root in evidence for root in WATCHED_ROOTS)


def load_inputs(evidence_dir: Path, name: str) -> RunInputs:
    """Read ``<evidence_dir>/<name>`` (see the module docstring); refuse a malformed file."""
    path = evidence_dir / name
    if not path.is_file() or path.is_symlink():
        raise _refuse("pt10_inputs_missing", name)
    data = path.read_bytes()
    if len(data) > _MAX_BYTES:
        raise _refuse("pt10_inputs_too_large")
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _refuse("pt10_inputs_not_json") from None
    if not isinstance(document, dict) or document.get("schema") != INPUTS_SCHEMA:
        raise _refuse("pt10_inputs_schema")
    bundle = document.get("freeze_bundle")
    if bundle is not None and (
        not isinstance(bundle, dict) or _SHA.fullmatch(str(bundle.get("sha256"))) is None
    ):
        raise _refuse("pt10_inputs_invalid", "freeze_bundle")
    models = document.get("models")
    if not isinstance(models, dict) or not models:
        raise _refuse("pt10_inputs_invalid", "models")
    p0 = document.get("p0", {})
    carry = document.get("carry")
    if carry is not None and (not isinstance(carry, dict) or type(carry.get("fails")) is not bool):
        raise _refuse("pt10_inputs_invalid", "carry")
    governing = document.get("governing", PRIMARY_TAG)
    if governing not in models:
        raise _refuse("pt10_inputs_invalid", "governing")
    bundle_path = None if bundle is None else Path(_text(bundle.get("path"), "freeze_bundle.path"))
    head_to_head = document.get("head_to_head")
    if head_to_head is not None and (
        not isinstance(head_to_head, dict) or set(head_to_head) != {"primary_records"}
    ):
        raise _refuse("pt10_inputs_invalid", "head_to_head")
    return RunInputs(
        bundle_path=bundle_path,
        bundle_sha256=None if bundle is None else bundle["sha256"],
        embedding_tag=_text(document.get("embedding_tag"), "embedding_tag"),
        models={tag: _model(tag, value) for tag, value in models.items()},
        p0={tag: _p0(tag, value) for tag, value in dict(p0).items()},
        carry=None if carry is None else CarryInput(fails=carry["fails"]),
        head_to_head_primary=None
        if head_to_head is None
        else Path(_text(head_to_head.get("primary_records"), "head_to_head.primary_records")),
        governing=governing,
    )


def _sha(node: Mapping[str, Any], key: str, what: str) -> str:
    value = node.get(key)
    if not isinstance(value, str) or _SHA.fullmatch(value) is None:
        raise _refuse("freeze_bundle_lacks_value", what)
    return value


def check_freeze_bundle(
    inputs: RunInputs, *, manifest_sha256: str, digests: Mapping[str, str]
) -> None:
    """Refuse unless the freeze bundle is recorded **and matches the run** (amendment 1 § 6).

    The file exists, hashes to the sha256 the inputs name, and its recorded values equal both
    what the run claims and the shipped assets the run is about to use (F-53v-02):

    * the manifest sha256 the run loaded, and the single governing leg's full digest (also
      compared with the bundle's own ``designation.single_governing_leg`` entry, so a bundle
      cannot name a re-pointed tag and still pass; a residual ``primary``/``challenger``
      designation is tolerated in the bundle but read by nothing);
    * the shipped prompt text and wrapper sha256s -- the prompt assets that shape the seam's
      ``state`` message (retired with the seam: the options-file, thinking-configuration and
      ``policy_decision_format``-schema checks, along with the per-configuration claims, are no
      longer bundle-checked; S-59r re-authors the bundle for the seam).

    The ``seeds`` limb is retired with subject (post-freeze delta amendment 5): no ``seeds`` node
    exists on the seam's bundle, and the pass structure it guarded remains asserted from the run's
    own recorded pass starts at ``tests/unit/pt10/test_pt10_run.py:85``."""
    path = inputs.bundle_path
    if path is None or inputs.bundle_sha256 is None:
        raise _refuse("freeze_bundle_not_recorded")
    if not path.is_file() or path.is_symlink():
        raise _refuse("freeze_bundle_not_recorded")
    data = path.read_bytes()
    if len(data) > _MAX_BYTES * 8:
        raise _refuse("freeze_bundle_too_large")
    if hashlib.sha256(data).hexdigest() != inputs.bundle_sha256:
        raise _refuse("freeze_bundle_sha_mismatch")
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _refuse("freeze_bundle_not_json") from None
    if not isinstance(document, dict):
        raise _refuse("freeze_bundle_not_json")
    _check_manifest_and_digests(document, manifest_sha256=manifest_sha256, digests=digests)
    _check_prompt_assets(document, digests=digests)


def _node(node: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    """A child mapping that must exist; a bundle that skips it is refused by the field checks."""
    value = node.get(key)
    return value if isinstance(value, dict) else {}


def _check_manifest_and_digests(
    document: Mapping[str, Any], *, manifest_sha256: str, digests: Mapping[str, str]
) -> None:
    manifest = _node(document, "eval_set")
    manifests = _node(manifest, "manifests")
    gate = _node(manifests, "manifest_gate.jsonl")
    if _sha(gate, "sha256", "manifest_gate.jsonl") != manifest_sha256:
        raise _refuse("freeze_bundle_lacks_manifest")
    designation = _node(document, "designation")
    pinned: dict[str, str] = {}
    leg = _node(designation, "single_governing_leg")
    leg_tag = leg.get("model_tag")
    if isinstance(leg_tag, str) and isinstance(leg.get("full_digest"), str):
        pinned[leg_tag] = str(leg["full_digest"])
    for tag, digest in sorted(digests.items()):
        if pinned.get(tag) != digest:
            raise _refuse("freeze_bundle_lacks_digest", tag)


def _check_prompt_assets(document: Mapping[str, Any], *, digests: Mapping[str, str]) -> None:
    """The bundle's prompt/wrapper sha256s equal the shipped assets it freezes."""
    assets = _node(document, "prompt_assets")
    policy = _node(assets, "policy_md")
    root = package_asset_root()
    _same(
        _file_sha(root / "policy.md"),
        _sha(policy, "sha256", "prompt_assets.policy_md"),
        "policy",
    )
    for tag in digests:
        wrapper_file = load_wrapper(tag).file_name
        entry = next(
            (
                value
                for key, value in assets.items()
                if key.startswith("wrapper_")
                and isinstance(value, dict)
                and str(value.get("path", "")).endswith(wrapper_file)
            ),
            None,
        )
        if entry is None:
            raise _refuse("freeze_bundle_lacks_wrapper", tag)
        found = _file_sha(root / wrapper_file)
        recorded_sha = _sha(entry, "sha256", f"wrapper:{tag}")
        _same(found, recorded_sha, f"wrapper:{tag}")


def _same(found: str, recorded: str, what: str) -> None:
    if found != recorded or not _SHA.fullmatch(recorded):
        raise _refuse("freeze_bundle_sha_mismatch", what)


def _file_sha(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        raise _refuse("freeze_bundle_assets_unreadable", str(path)) from None


def package_asset_root() -> Path:
    """The shipped classifier prompt directory as a filesystem path: the freeze-bundle check
    reads the shipped bytes to compare the bundle's recorded hashes with what will run."""
    from importlib.resources import as_file, files  # noqa: PLC0415 - import cycle (D2)

    with as_file(files("martes").joinpath("prompts", "classifier")) as base:
        return Path(base)
