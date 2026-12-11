"""The carry-check tool: invariants 1, 4 and 5 between two pins (amendment 3 section 3.2; A18).

PT-10 credit carries from the run-of-record pin ``P0`` to a later pin ``Pn`` only if every
invariant of amendment 3 section 3.2 holds. This tool computes three of them from two pin
records (or two shas):

1. **Freeze bundle.** Every hash in the bundle is unchanged between P0 and Pn: the same names,
   the same values. Evidence names the bundle entries that differ (never a value).
4. **Images.** Each image was built from a verified ``git archive`` export of its recorded sha
   (``export_verified``, S-64c and S-64): without that, invariant 5 cannot be evaluated and
   carry fails. When the engine **and** test-runner digests both equal P0's, invariant 5 holds
   trivially; otherwise invariant 5 decides.
5. **Code and build inputs.** ``git diff P0..Pn`` is empty over the **watched set**: (a) the
   classifier paths, (b) the build inputs, (c) the import closure (``proving.pt10.closure``).
   If the closure at P0 and at Pn differ **as sets**, carry fails whatever the diff says.

Invariants 2 (model identity), 3 (daemon version) and 6 (host) are not computed here: S-65r
re-reads the first two and the host fields record the third, and S-65c assembles the carry
record from all of it. Any invariant that fails, or **cannot be evaluated** (an unreadable sha,
a missing bundle, a ``--repo`` that resolves to no git repository -- everything is read at the
toplevel ``git rev-parse --show-toplevel`` resolves, never at the directory named, S-62a F-02),
is ``None`` or ``False`` and means no carry; ``carry_possible`` is true only
when all three are true.

A pin record is a small JSON document (``martes.pt10.pin/1``): ``pin_id``, ``sha``, the two
image digests, ``export_verified``, the ``bundle`` of name to sha256, and the lists of
site-layer or test configuration files PT-10 loaded and of catalog PT-10 entry paths. It holds
ids and hashes only. Comparisons are always P0 to Pn, never Pn-1 to Pn.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proving.pt10.closure import (
    CLOSURE_SCHEMA,
    GitTree,
    closure_document,
    git_output,
    git_toplevel,
    paths_of,
)
from proving.runner.errors import RunnerRefused

__all__ = [
    "BUILD_INPUTS",
    "CARRY_SCHEMA",
    "CLASSIFIER_PREFIXES",
    "PIN_SCHEMA",
    "PinRecord",
    "carry_check",
    "load_pin",
    "main",
]

CARRY_SCHEMA: Final = "martes.pt10.carry-check/1"
PIN_SCHEMA: Final = "martes.pt10.pin/1"
CLASSIFIER_PREFIXES: Final = (
    *(
        f"martes/src/martes/{d}/"
        for d in ("llm", "policy", "contracts", "registry", "prompts", "config", "egress")
    ),
    "martes/evals/c26_v1/classifier/",
    "martes/tests/proving/pt10/",
    "martes/tests/proving/cases/pt10/",
)
BUILD_INPUTS: Final = (
    "martes/pyproject.toml",
    "martes/uv.lock",
    "martes/.dockerignore",
    "martes/deploy/engine/",
    "martes/deploy/test-runner/",
    "martes/deploy/compose.yaml",
)
_REQUIREMENTS: Final = re.compile(
    r"(?:^|/)(?:requirements[^/]*\.txt|constraints[^/]*\.(?:txt|in))$", re.ASCII
)
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_HEX64: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_NAME: Final = re.compile(r"[a-z][a-z0-9_.-]{0,63}", re.ASCII)
_PIN_KEYS: Final = frozenset(
    {
        "schema",
        "pin_id",
        "sha",
        "engine_digest",
        "test_runner_digest",
        "export_verified",
        "bundle",
        "loaded_config_files",
        "catalog_pt10_paths",
    }
)


@dataclass(frozen=True)
class PinRecord:
    """A recorded build pin as far as the carry invariants read it. ``None`` means not recorded."""

    pin_id: str
    sha: str
    engine_digest: str | None = None
    test_runner_digest: str | None = None
    export_verified: bool | None = None
    bundle: Mapping[str, str] | None = None
    loaded_config_files: tuple[str, ...] = ()
    catalog_pt10_paths: tuple[str, ...] = ()


def load_pin(path: Path) -> PinRecord:
    try:
        document: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RunnerRefused("pin_record_unreadable") from None
    if (
        not isinstance(document, dict)
        or document.get("schema") != PIN_SCHEMA
        or not set(document) <= _PIN_KEYS
    ):
        raise RunnerRefused("pin_record_shape")
    for name in ("engine_digest", "test_runner_digest"):
        value = document.get(name)
        if value is not None and (type(value) is not str or _IMAGE_ID.fullmatch(value) is None):
            raise RunnerRefused("pin_record_digest_invalid", name)
    bundle = document.get("bundle")
    if bundle is not None and (
        not isinstance(bundle, dict)
        or any(
            type(k) is not str
            or _NAME.fullmatch(k) is None
            or type(v) is not str
            or _HEX64.fullmatch(v) is None
            for k, v in bundle.items()
        )
    ):
        raise RunnerRefused("pin_record_bundle_invalid")
    verified = document.get("export_verified")
    if verified is not None and type(verified) is not bool:
        raise RunnerRefused("pin_record_export_invalid")
    lists: dict[str, tuple[str, ...]] = {}
    for key in ("loaded_config_files", "catalog_pt10_paths"):
        items = document.get(key, [])
        if not isinstance(items, list) or any(
            type(i) is not str or not i or i.startswith("/") or ".." in i.split("/") for i in items
        ):
            raise RunnerRefused("pin_record_paths_invalid", key)
        lists[key] = tuple(items)
    pin_id, sha = document.get("pin_id"), document.get("sha")
    if type(pin_id) is not str or _NAME.fullmatch(pin_id.lower()) is None or type(sha) is not str:
        raise RunnerRefused("pin_record_identity_invalid")
    return PinRecord(
        pin_id=pin_id,
        sha=sha,
        engine_digest=document.get("engine_digest"),
        test_runner_digest=document.get("test_runner_digest"),
        export_verified=verified,
        bundle=dict(bundle) if bundle is not None else None,
        loaded_config_files=lists["loaded_config_files"],
        catalog_pt10_paths=lists["catalog_pt10_paths"],
    )


def _files_at(repo: Path, sha: str, pathspec: str) -> list[str]:
    listing = git_output(repo, "ls-tree", "-r", "-z", "--name-only", sha, "--", pathspec)
    return [p.decode("utf-8") for p in listing.split(b"\0") if p]


def _requirements_files(repo: Path, p0: str, pn: str) -> tuple[str, ...]:
    found: set[str] = set()
    for sha in (p0, pn):
        found.update(f for f in _files_at(repo, sha, "martes") if _REQUIREMENTS.search(f))
    return tuple(sorted(found))


def _changed(repo: Path, p0: str, pn: str, pathspecs: Sequence[str]) -> list[str]:
    out = git_output(repo, "diff", "--name-only", "--no-renames", "-z", p0, pn, "--", *pathspecs)
    return sorted(p.decode("utf-8") for p in out.split(b"\0") if p)


def _inv1(p0: PinRecord, pn: PinRecord) -> dict[str, Any]:
    if p0.bundle is None or pn.bundle is None:
        return {"n": 1, "name": "freeze_bundle", "holds": None, "reason": "bundle_not_recorded"}
    differing = sorted(
        k for k in set(p0.bundle) | set(pn.bundle) if p0.bundle.get(k) != pn.bundle.get(k)
    )
    return {
        "n": 1,
        "name": "freeze_bundle",
        "holds": not differing,
        "entries": len(p0.bundle),
        "differing_entries": differing,
    }


def _images_equal(p0: PinRecord, pn: PinRecord) -> bool | None:
    pairs = [
        (p0.engine_digest, pn.engine_digest),
        (p0.test_runner_digest, pn.test_runner_digest),
    ]
    if any(a is None or b is None for a, b in pairs):
        return None
    return all(a == b for a, b in pairs)


def _inv4(p0: PinRecord, pn: PinRecord) -> dict[str, Any]:
    equal = _images_equal(p0, pn)
    verified = p0.export_verified is True and pn.export_verified is True
    return {
        "n": 4,
        "name": "images",
        "holds": verified
        if p0.export_verified is not None and pn.export_verified is not None
        else None,
        "export_verified_p0": p0.export_verified,
        "export_verified_pn": pn.export_verified,
        "engine_and_test_runner_digests_equal": equal,
        "invariant_5_trivial": bool(equal and verified),
    }


def _inv5(repo: Path, p0: PinRecord, pn: PinRecord, *, trivial: bool) -> dict[str, Any]:
    try:
        # The root is resolved and verified before anything is compared (S-62a F-02): git reads
        # run at the repository toplevel the given root resolves to, so a root outside a
        # repository -- or any other unreadable root -- is refusal data, never an empty compare.
        repo = git_toplevel(repo)
        closure_p0 = closure_document(GitTree(repo, p0.sha), sha=p0.sha)
        closure_pn = closure_document(GitTree(repo, pn.sha), sha=pn.sha)
        set_p0, set_pn = paths_of(closure_p0), paths_of(closure_pn)
        if not set_p0 or not set_pn:
            raise RunnerRefused("closure_empty")
        a_paths = (*CLASSIFIER_PREFIXES, *p0.catalog_pt10_paths, *pn.catalog_pt10_paths)
        b_paths = (
            *BUILD_INPUTS,
            *_requirements_files(repo, p0.sha, pn.sha),
            *p0.loaded_config_files,
            *pn.loaded_config_files,
        )
        c_paths = sorted(set_p0 | set_pn)
        changed_a = _changed(repo, p0.sha, pn.sha, sorted(set(a_paths)))
        changed_b = _changed(repo, p0.sha, pn.sha, sorted(set(b_paths)))
        changed_c = _changed(repo, p0.sha, pn.sha, c_paths)
    except RunnerRefused as refused:
        return {
            "n": 5,
            "name": "code_and_build_inputs",
            "holds": None,
            "reason": refused.reason_code,
        }
    closures_equal = set_p0 == set_pn
    diff_empty = not (changed_a or changed_b or changed_c)
    holds = trivial or (closures_equal and diff_empty)
    return {
        "n": 5,
        "name": "code_and_build_inputs",
        "holds": holds,
        "holds_trivially_by_equal_images": trivial,
        "closure": {
            "schema": CLOSURE_SCHEMA,
            "p0_count": len(set_p0),
            "pn_count": len(set_pn),
            "p0_list_sha256": closure_p0["list_sha256"],
            "pn_list_sha256": closure_pn["list_sha256"],
            "equal_as_sets": closures_equal,
            "only_in_p0": sorted(set_p0 - set_pn),
            "only_in_pn": sorted(set_pn - set_p0),
        },
        "changed": {
            "a_classifier_paths": changed_a,
            "b_build_inputs": changed_b,
            "c_closure": changed_c,
        },
        "diff_empty": diff_empty,
    }


def carry_check(repo: Path, p0: PinRecord, pn: PinRecord) -> dict[str, Any]:
    """Invariants 1, 4 and 5 for ``P0 -> Pn`` (see the module docstring)."""
    inv1 = _inv1(p0, pn)
    inv4 = _inv4(p0, pn)
    inv5 = _inv5(repo, p0, pn, trivial=bool(inv4["invariant_5_trivial"]))
    holds = [inv1["holds"], inv4["holds"], inv5["holds"]]
    return {
        "schema": CARRY_SCHEMA,
        "p0": {"pin_id": p0.pin_id, "sha": p0.sha},
        "pn": {"pin_id": pn.pin_id, "sha": pn.sha},
        "invariants": [inv1, inv4, inv5],
        "not_computed_here": {
            "2_model_identity": "re-read by S-65r",
            "3_daemon_version": "compared by S-65r and S-65c",
            "6_host": "recorded by the host fields",
        },
        "carry_possible": all(h is True for h in holds),
        "unevaluated": [n for n, h in zip((1, 4, 5), holds, strict=True) if h is None],
    }


def main(argv: Sequence[str] | None = None) -> int:
    """``python -m proving.pt10.carry --repo ROOT --p0 FILE --pn FILE [--out FILE]``."""
    parser = argparse.ArgumentParser(prog="proving.pt10.carry")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--p0", type=Path, required=True, help="pin record of P0 (JSON)")
    parser.add_argument("--pn", type=Path, required=True, help="pin record of Pn (JSON)")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    result = carry_check(args.repo, load_pin(args.p0), load_pin(args.pn))
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if args.out is None:
        sys.stdout.write(text)
    else:
        args.out.write_text(text, encoding="utf-8")
    return 0 if result["carry_possible"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
