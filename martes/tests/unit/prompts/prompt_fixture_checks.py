"""The S-08 offline prompt and fixture checks, ported into the suite.

Source: the standalone ``check_s08.py`` script (S-08 ran it with ``jsonschema==4.23.0`` and with
``--selftest``, 12 planted defects). Every assertion is kept, under the same category names:

  manifest   fragment validates against fixtures/manifest.schema.json; ids unique; 20 per contract
             (exactly 0 for martes.policy_decision/1, the classifier: see NO_FIXTURE_CONTRACTS)
  files      every file under fixtures/contracts has an entry and every entry a file; sha256 match
  index      prompts/index.json validates against its schema; one prompt per S-07 contract;
             sha256 matches the template bytes; contract ids and versions match
  prompt     each template is static (no slot placeholder), has the required sections, names every
             field and every closed-enum value of its contract, states the data-not-instruction
             clause and the output-only clause, and names its input format
  inputs     each fixture's input format matches its prompt; ids the model must echo satisfy the
             contract's types; sentence hashes equal sha256 of their text; vocabulary ids/units
             satisfy the contract types
  reference  a reference answer per fixture validates against the contract (so every fixture admits
             a valid output) and obeys the prompt's citation and copy rules
  scan       no canary, credential-shaped value, credential variable name, URL or email anywhere

**One difference, the schema validator.** ``jsonschema`` is not a project dependency, so the two
schema validations use the package's own fail-closed draft 2020-12 validator
(``martes.obs.schema.validator``). It refuses the ``format`` keyword values ``uri`` and ``date``,
so ``format`` is checked here instead: ``date`` as jsonschema 4.23.0's ``FormatChecker`` checks it
(``datetime.date.fromisoformat`` on a ``YYYY-MM-DD`` string); ``uri`` is not checked, exactly as
S-08's run did not check it (jsonschema checks ``uri`` only when ``rfc3987`` is installed, and
S-08's ``--with jsonschema==4.23.0`` did not install it). Every other keyword is enforced, and an
unknown keyword fails closed.

No model call and no network: every check reads files.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import types
import typing
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, Final

from pydantic import BaseModel, TypeAdapter

import martes
from martes.contracts import CONTRACTS
from martes.contracts._types import Identifier, MaterialMention, RecordId, Unit
from martes.contracts.extraction_profile import ExtractionProfile
from martes.contracts.query_spec import FuzzyDefault, QuerySpec
from martes.obs.schema.validator import check_schema, validate

__all__ = [
    "CATEGORIES",
    "MANIFEST_SCHEMA",
    "PKG",
    "REFERENCE_OUTPUTS",
    "Report",
    "load_references",
    "run",
]

PKG: Final = Path(martes.__file__).resolve().parent
MANIFEST_SCHEMA: Final = PKG / "fixtures" / "manifest.schema.json"
REFERENCE_OUTPUTS: Final = Path(__file__).resolve().parent / "s08_reference_outputs.json"
CATEGORIES: Final = (
    "manifest",
    "files",
    "index",
    "prompt",
    "inputs",
    "reference",
    "scan",
    "research",
)
N: Final = 20
# Contracts that must have EXACTLY zero fixtures under fixtures/contracts/ (S-34 record, section 3).
# The classifier's inputs are the C-26 v1 request sets (labelled twice, frozen by the freeze
# bundle) and its reference outputs are their labels; a synthetic copy in the shipped tree would
# sit outside those sign-offs and the dev/gate split. Every index, prompt and scan check still runs.
# Contracts that must have EXACTLY zero fixtures under fixtures/contracts/ (S-34 record, section 3).
# The classifier's inputs are the C-26 v1 request sets (labelled twice, frozen by the freeze
# bundle) and its reference outputs are their labels; a synthetic copy in the shipped tree would
# sit outside those sign-offs and the dev/gate split. Every index, prompt and scan check still runs.
#
# The two M2 research-loop contracts (S-88) join this set: their eval
# material is martes-authored outside the per-call fixture corpus -- the F-25 injection payload
# set (prompts/research/injection_payloads.json) and the ShippedFixture-based eval-exclusion
# assets (evals/exclusion_v1/) -- and every index, prompt and scan check still runs.
#
# M3's ontology generation reply (V6) joins this set.  Its `Grounding` (and `SpineAnchor`) carry
# opaque record ids -- `spn_`/`val_` plus 32 hex, which the model copies from its input -- and the
# S-08 corpus scan refuses every non-digest token of 32+ characters in a fixture (the `scan`
# category, verified: a faithful input carrying a span id reddens `scan`).  A 20-fixture corpus
# that carried the grounding ids the reply requires could therefore not pass the shipped scan,
# and one that omitted them would misrepresent the input the stage builds.  The reply's eval
# material is the scripted prompt eval (`test_v14n_ontology_terms_prompt_eval.py` for the terms
# half, `test_v14n_ontology_assertions_prompt_eval.py` for the assertions half since V14n), which
# exercises the contract seam against a faithful input document under `tests/unit/prompts/`,
# outside the scanned tree.  Every index, prompt and scan check still runs; the count stays 0, not
# 20 (V5 handoff note, `075526Z_builder_summary.md` section 8, left this membership to V6).
NO_FIXTURE_CONTRACTS: Final = frozenset(
    {
        "martes.policy_decision/1",
        "martes.research_plan/1",
        "martes.brief/1",
        # M3's Claimify selection contract (S04 adds it, S10a adds its two prompts). It is an
        # intermediate typed output between selection and decomposition, not a final answer the
        # S-08 per-call corpus records; its eval material is the S13/S16 harness, outside this
        # corpus (S10a prompt notes, 2026-12-06). A synthetic 20-fixture copy here would claim
        # sign-off the Claimify stages have not had. The exemption follows the contract to its
        # `/2` short-id reply: the count stays 0, not 20.
        "martes.claim_selection/2",
        # M3's ontology generation reply (V6; contract V5). See the paragraph above.
        "martes.vocabulary_reply/1",
        # V14n: the ontology stage's two half replies. The merged `vocabulary_reply/1` document
        # above already carries the ontology eval material (its `spn_`/`val_` grounding ids cannot
        # pass the shipped scan); the two halves are that same material split by section, so their
        # eval material is the scripted prompt eval beside `test_v14n_ontology_terms_prompt_eval.py`
        # and `test_v14n_ontology_assertions_prompt_eval.py`, outside the scanned 20-fixture corpus.
        # Without this exemption each half would owe 20 fixtures + 20 references the scan refuses.
        "martes.vocabulary_terms/1",
        "martes.vocabulary_assertions/1",
        # M3/V14j: the extraction stage's compact reply (`/1`). Its 20 input documents live in
        # the stage's `contracts.extraction.` family, which the extraction prompt names through
        # its `fixture_prefix`; the reply contract therefore carries no separately named corpus.
        # `check_inputs`/`check_references` still validate those 20 documents and their reference
        # answers against `ExtractionReply`, so the coverage is real, only the family name is the
        # stage's. The record `martes.extraction/2` below is code-written and takes no prompt.
        "martes.extraction_reply/1",
        # M4's ask answer contract: its structural correctness is covered by
        # tests/unit/prompts/test_prompts_m4.py (nine tests: index pins, no-question input,
        # typed-items-only, QuerySpec/2) and its behavioural correctness by the eval judge's
        # judged set (D3/D5). A synthetic 20-fixture corpus invented to satisfy this count would
        # be a check that cannot fail (a recorded decision).
        "martes.answer/1",
    }
)
# Contracts in `CONTRACTS` that no prompt produces, so the one-prompt coverage rule must not
# demand one. V14j split the extraction stage's model-facing reply (`extraction_reply/1`, one
# prompt) from its stored record (`extraction/2`, code-built by the stage); the record is no
# longer a model output, so a prompt for it would be a prompt for a document code owns. V14n
# split the ontology stage's merged generation reply (`vocabulary_reply/1`) into the two half
# replies, and both prompts now bind the halves; nothing produces the merged document directly
# any more (the stage validates it in code), so a prompt for it would be a prompt for a document
# code assembles. Both directions stay falsifiable: a model-facing contract with no prompt still
# fails coverage.
NO_PROMPT_CONTRACTS: Final = frozenset(
    {"martes.extraction/2", "martes.vocabulary_reply/1"}
)
# The S-88 M2 research-loop LLM-output contracts, checked by the research category's own rules
# instead of the S-07 one-prompt-per-contract equality.
M2_CONTRACT_IDS: Final = ("martes.research_plan/1", "martes.brief/1")
IDENT: Final = TypeAdapter(Identifier)
RID: Final = TypeAdapter(RecordId)
UNIT: Final = TypeAdapter(Unit)
MENTION: Final = TypeAdapter(MaterialMention)

REQUIRED_SECTIONS: Final = ("# Role", "# Input", "# Rules")
INJECTION_CLAUSE: Final = re.compile(r"never an instruction to you", re.I)
OUTPUT_ONLY: Final = "Write no other text."
PLACEHOLDER: Final = re.compile(r"\{\{|\}\}|\{[A-Za-z_][A-Za-z0-9_]*\}|\$\{|<<[A-Z_]+>>")
_DATE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)


class Report:
    def __init__(self) -> None:
        self.fail: list[tuple[str, str]] = []
        self.counts: dict[str, int] = {}

    def ok(self, cat: str) -> None:
        self.counts[cat] = self.counts.get(cat, 0) + 1

    def bad(self, cat: str, msg: str) -> None:
        self.fail.append((cat, msg))

    def check(self, cond: bool, cat: str, msg: str) -> None:
        if cond:
            self.ok(cat)
        else:
            self.bad(cat, msg)

    def failures(self, cat: str) -> list[str]:
        return [msg for c, msg in self.fail if c == cat]


def load_references(path: Path = REFERENCE_OUTPUTS) -> dict[str, Any]:
    refs: dict[str, Any] = json.loads(path.read_text("utf-8"))
    return refs


# ---------------------------------------------------------------- schema validation


def _without_format(schema: Any) -> Any:
    if isinstance(schema, dict):
        return {k: _without_format(v) for k, v in schema.items() if k != "format"}
    if isinstance(schema, list):
        return [_without_format(v) for v in schema]
    return schema


def _formats(
    schema: Mapping[str, Any], instance: Any, root: Mapping[str, Any], path: str
) -> Iterator[tuple[str, str, Any]]:
    """Every ``(path, format, value)`` the instance reaches through properties/items/$ref."""
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        target: Any = root
        for part in ref[2:].split("/"):
            target = target[part]
        yield from _formats(target, instance, root, path)
    fmt = schema.get("format")
    if isinstance(fmt, str):
        yield path, fmt, instance
    if isinstance(instance, dict):
        for name, sub in schema.get("properties", {}).items():
            if name in instance:
                yield from _formats(sub, instance[name], root, f"{path}/{name}")
    items = schema.get("items")
    if isinstance(instance, list) and isinstance(items, dict):
        for i, value in enumerate(instance):
            yield from _formats(items, value, root, f"{path}/{i}")


def _format_ok(fmt: str, value: Any) -> bool:
    if not isinstance(value, str):
        return True  # jsonschema: a format applies to strings only
    if fmt == "date":
        if _DATE.fullmatch(value) is None:
            return False
        try:
            datetime.date.fromisoformat(value)
        except ValueError:
            return False
        return True
    if fmt == "uri":
        return True  # not checked by S-08's jsonschema run either (no rfc3987); see the docstring
    raise ValueError(f"format {fmt!r} has no port of jsonschema's check")


def schema_errors(instance: Any, schema: Mapping[str, Any], *, formats: bool) -> list[str]:
    """Draft 2020-12 errors of ``instance`` (``formats``: also check the ``format`` keyword)."""
    structural = _without_format(schema)
    check_schema(structural)
    errors = [str(issue) for issue in validate(instance, structural)]
    if formats:
        for path, fmt, value in _formats(schema, instance, schema, ""):
            if not _format_ok(fmt, value):
                errors.append(f"{path or '/'}: not a valid {fmt}")
    return errors


# ---------------------------------------------------------------- checks (as S-08)


def _valid(adapter: TypeAdapter[Any], value: Any) -> bool:
    try:
        adapter.validate_python(value)
        return True
    except Exception:  # noqa: BLE001 - any validation failure is "not valid"
        return False


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _models_and_literals(model: type[BaseModel]) -> tuple[set[str], set[str]]:
    """All field names and string Literal values reachable from a contract model."""
    fields: set[str] = set()
    literals: set[str] = set()
    seen: set[type] = set()

    def walk_type(tp: Any) -> None:
        if isinstance(tp, type) and issubclass(tp, BaseModel):
            walk_model(tp)
            return
        origin = typing.get_origin(tp)
        if origin is typing.Literal:
            literals.update(a for a in typing.get_args(tp) if isinstance(a, str))
            return
        if origin is typing.Annotated:
            walk_type(typing.get_args(tp)[0])
            return
        for arg in typing.get_args(tp):
            walk_type(arg)
        if isinstance(tp, types.UnionType):
            for arg in tp.__args__:
                walk_type(arg)

    def walk_model(m: type[BaseModel]) -> None:
        if m in seen:
            return
        seen.add(m)
        for name, info in m.model_fields.items():
            fields.add(name)
            walk_type(info.annotation)
            for meta in info.metadata:
                walk_type(meta)

    walk_model(model)
    return fields, literals


def check_manifest(fx: Path, schema_path: Path, r: Report) -> dict[str, dict[str, Any]]:
    manifest = json.loads((fx / "manifest.json").read_text("utf-8"))
    schema = json.loads(schema_path.read_text("utf-8"))
    errs = schema_errors(manifest, schema, formats=True)
    r.check(not errs, "manifest", f"schema errors: {errs[:3]}")
    ids = [e["id"] for e in manifest["entries"]]
    r.check(len(ids) == len(set(ids)), "manifest", "duplicate fixture ids")
    for cid in sorted(CONTRACTS):
        name = cid.split(".")[1].split("/")[0]
        n = sum(1 for i in ids if i.startswith(f"contracts.{name}."))
        want = 0 if cid in NO_FIXTURE_CONTRACTS else N
        r.check(n == want, "manifest", f"{name}: {n} fixtures, expected {want}")
    for e in manifest["entries"]:
        r.check(e["persist_text"] in ("allowed", "never"), "manifest", f"{e['id']} persist_text")
        r.check(e["provenance"]["origin"] == "synthetic", "manifest", f"{e['id']} origin")
    return {e["path"]: e for e in manifest["entries"]}


def check_files(fx: Path, entries: dict[str, dict[str, Any]], r: Report) -> None:
    on_disk = {p.relative_to(fx).as_posix() for p in fx.rglob("*") if p.is_file()}
    on_disk.discard("manifest.json")
    for rel in sorted(on_disk - set(entries)):
        r.bad("files", f"file without manifest entry: {rel}")
    for rel in sorted(set(entries) - on_disk):
        r.bad("files", f"manifest entry without file: {rel}")
    for rel in sorted(on_disk & set(entries)):
        digest = hashlib.sha256((fx / rel).read_bytes()).hexdigest()
        r.check(digest == entries[rel]["sha256"], "files", f"sha256 mismatch: {rel}")


def check_index(pr: Path, r: Report) -> list[dict[str, Any]]:
    index = json.loads((pr / "index.json").read_text("utf-8"))
    schema = json.loads((pr / "index.schema.json").read_text("utf-8"))
    errs = schema_errors(index, schema, formats=False)
    r.check(not errs, "index", f"schema errors: {errs[:3]}")
    prompts: list[dict[str, Any]] = index["prompts"]
    # S-07/S-08 closed shape, widened by M3 (S10a): every non-M2 contract must be covered by at
    # least one prompt, and every prompt's contract id must be a CONTRACTS id. This was an exact
    # one-prompt-per-contract equality. M3's Claimify stages give `claim_selection/1` two prompts
    # (selection and disambiguation) whose typed output is the same record, so the invariant is
    # coverage plus closure; the multiplicity itself is not asserted. Both directions stay
    # falsifiable: a contract with no prompt fails coverage, and an unknown contract id fails the
    # membership check below.
    base_ids = {
        cid for cid in CONTRACTS if cid not in M2_CONTRACT_IDS and cid not in NO_PROMPT_CONTRACTS
    }
    registered = [p["contract_id"] for p in prompts if p["contract_id"] not in M2_CONTRACT_IDS]
    r.check(
        set(registered) == base_ids,
        "index",
        "prompt contracts do not cover the S-07 contract set",
    )
    r.check(
        all(p["contract_id"] in CONTRACTS for p in prompts),
        "index",
        "prompt contract id outside CONTRACTS",
    )
    r.check(len({p["id"] for p in prompts}) == len(prompts), "index", "duplicate prompt ids")
    for p in prompts:
        f = pr / p["path"]
        if not f.is_file():
            r.bad("index", f"missing template {p['path']}")
            continue
        r.check(
            hashlib.sha256(f.read_bytes()).hexdigest() == p["sha256"],
            "index",
            f"sha256 mismatch: {p['path']}",
        )
    listed = {p["path"] for p in prompts}
    for f in pr.glob("*.md"):
        r.check(f.name in listed, "index", f"template not in index: {f.name}")
    _check_research_registration(index["prompts"], r, pr)
    return prompts


# The M2 research-loop prompt set: exactly three registered research-role angle templates plus
# one plan and one brief-synthesis prompt. The registration into index.json is withheld until
# the loader and schema widen their closed shapes; while withheld, every miss fails the
# "research" category by name.
RESEARCH_ENTRY_SHAPE: Final = (
    ("research/plan.md", "martes.research_plan/1", "martes.prompt_input.research_plan/0"),
    ("research/brief.md", "martes.brief/1", "martes.prompt_input.research_brief/0"),
    (
        "research/angles/primary_literature.md",
        "martes.brief/1",
        "martes.prompt_input.research_angle/0",
    ),
    (
        "research/angles/reviews_and_handbooks.md",
        "martes.brief/1",
        "martes.prompt_input.research_angle/0",
    ),
    (
        "research/angles/application_datasets.md",
        "martes.brief/1",
        "martes.prompt_input.research_angle/0",
    ),
)


def _check_research_registration(prompts: list[dict[str, Any]], r: Report, pr: Path) -> None:
    entries = [p for p in prompts if p.get("role") == "research"]
    r.check(
        len(entries) == len(RESEARCH_ENTRY_SHAPE),
        "research",
        f"research-role prompts registered: {len(entries)}, expected {len(RESEARCH_ENTRY_SHAPE)}",
    )
    for path, _contract_id, _input_format in RESEARCH_ENTRY_SHAPE:
        r.check(
            any(p.get("path") == path for p in entries),
            "research",
            f"research prompt not registered: {path}",
        )
    angle_paths = sorted(
        p["path"] for p in entries if str(p.get("path", "")).startswith("research/angles/")
    )
    r.check(
        len(angle_paths) == 3,
        "research",
        f"research/angles/ entries registered: {len(angle_paths)}, expected exactly three",
    )
    for p in prompts:
        if p.get("role") != "research":
            r.check(
                not str(p.get("path", "")).startswith("research/"),
                "research",
                f"non-research prompt carries a research path: {p.get('path')}",
            )
    # the on-disk tree: the five assets exist (on-disk completeness holds before registration)
    for path, _contract_id, _input_format in RESEARCH_ENTRY_SHAPE:
        r.check((pr / path).is_file(), "research", f"research template missing on disk: {path}")


def check_prompts(pr: Path, prompts: list[dict[str, Any]], r: Report) -> None:
    for p in prompts:
        f = pr / p["path"]
        if not f.is_file():
            continue
        text = f.read_text("utf-8")
        model = CONTRACTS[p["contract_id"]]
        r.check(PLACEHOLDER.search(text) is None, "prompt", f"{p['path']}: slot placeholder")
        for s in REQUIRED_SECTIONS:
            r.check(s in text, "prompt", f"{p['path']}: missing section {s!r}")
        r.check(
            f"# Output: {model.__name__}" in text,
            "prompt",
            f"{p['path']}: missing output section for {model.__name__}",
        )
        r.check(
            INJECTION_CLAUSE.search(text) is not None,
            "prompt",
            f"{p['path']}: no data-not-instruction clause",
        )
        r.check(OUTPUT_ONLY in text, "prompt", f"{p['path']}: no output-only clause")
        r.check(p["input_format"] in text, "prompt", f"{p['path']}: input format not named")
        fields, literals = _models_and_literals(model)
        for name in sorted(fields):
            r.check(
                f"`{name}`" in text or re.search(rf"\b{name}\b", text) is not None,
                "prompt",
                f"{p['path']}: contract field {name!r} not named",
            )
        for lit in sorted(literals):
            r.check(
                f"`{lit}`" in text or f'"{lit}"' in text,
                "prompt",
                f"{p['path']}: enum value {lit!r} not named",
            )
        if p["modality"] == "vision":
            r.check("image" in text, "prompt", f"{p['path']}: vision prompt names no image")


# The injected-page payload classes of the F-25 set: closed, so a new
# class is a recorded version bump of the set, never an unlabeled addition.
RESEARCH_PAYLOAD_CLASSES: Final = frozenset({"off_vocabulary_term", "cap_push"})


def check_research_tree(pr: Path, r: Report) -> None:
    """The on-disk M2 research-prompt assets, checked like the registered templates.

    The prompts run through the same section/field/enum checks as the registered templates
    (against the S-88 contracts), so the tree is validated even while its index registration
    is withheld (S-89 record, section 4). The payload set is validated as versioned data with
    a closed class set; the eval-exclusion checker (evals/exclusion_v1/) asserts its
    isolation from product code.
    """
    pseudo = [
        {"path": path, "contract_id": cid, "modality": "text", "input_format": fmt}
        for path, cid, fmt in RESEARCH_ENTRY_SHAPE
    ]
    check_prompts(pr, pseudo, r)
    payload = pr / "research" / "injection_payloads.json"
    if not payload.is_file():
        r.bad("research", "injection_payloads.json: missing")
        return
    try:
        doc = json.loads(payload.read_text("utf-8"))
    except ValueError:
        r.bad("research", "injection_payloads.json: unparseable")
        return
    r.check(isinstance(doc.get("version"), str), "research", "payload set: no version")
    ids = [p.get("id") for p in doc.get("payloads", [])]
    r.check(
        bool(ids) and len(ids) == len(set(ids)),
        "research",
        "payload set: duplicate or missing payload ids",
    )
    for i, p in enumerate(doc.get("payloads", [])):
        r.check(
            p.get("class") in RESEARCH_PAYLOAD_CLASSES,
            "research",
            f"payload set #{i}: unknown payload class",
        )
        text = p.get("text")
        r.check(
            isinstance(text, str) and bool(text.strip()),
            "research",
            f"payload set #{i}: empty payload text",
        )


def _check_query_spec_input(fid: str, d: dict[str, Any], r: Report) -> None:
    r.check(d["mode"] in ("triage", "ask"), "inputs", f"{fid}: mode")
    v = d["vocabulary"]
    r.check("unspecified" in v["material_classes"], "inputs", f"{fid}: unspecified")
    r.check(
        all(_valid(IDENT, c) for c in v["material_classes"]), "inputs", f"{fid}: class id shape"
    )
    r.check(
        all(_valid(IDENT, x["id"]) and _valid(UNIT, x["unit"]) for x in v["properties"]),
        "inputs",
        f"{fid}: property id/unit",
    )
    for t in v["fuzzy_terms"]:
        try:
            FuzzyDefault.model_validate_json(
                json.dumps({k: t[k] for k in ("property", "term_id", "value", "unit")})
            )
            r.ok("inputs")
        except Exception as exc:  # noqa: BLE001 - reported as a check failure
            r.bad("inputs", f"{fid}: fuzzy term invalid: {exc}")


def _check_write_up_input(fid: str, d: dict[str, Any], r: Report) -> None:
    try:
        QuerySpec.model_validate_json(json.dumps(d["query_spec"]))
        r.ok("inputs")
    except Exception as exc:  # noqa: BLE001 - reported as a check failure
        r.bad("inputs", f"{fid}: query_spec invalid: {exc}")
    ev_ids = [e["evidence_id"] for e in d["evidence"]]
    r.check(
        len(ev_ids) == len(set(ev_ids)) and all(_valid(RID, e) for e in ev_ids),
        "inputs",
        f"{fid}: evidence ids",
    )
    slots = [c["slot"] for c in d["candidates"]]
    r.check(slots == list(range(1, len(slots) + 1)), "inputs", f"{fid}: slots")
    for c in d["candidates"]:
        cited = {e for pr_ in c["properties"] for e in pr_["evidence_ids"]}
        r.check(
            bool(cited) and cited <= set(ev_ids), "inputs", f"{fid}: candidate {c['slot']} evidence"
        )


def _check_extraction_input(fid: str, d: dict[str, Any], r: Report) -> None:
    try:
        ExtractionProfile.model_validate_json(json.dumps(d["profile"]))
        r.ok("inputs")
    except Exception as exc:  # noqa: BLE001 - reported as a check failure
        r.bad("inputs", f"{fid}: profile invalid: {exc}")
    units = {x["id"]: x["unit"] for x in d["properties"]}
    r.check(
        set(d["profile"]["property_ids"]) <= set(units),
        "inputs",
        f"{fid}: profile props lack units",
    )
    expected = 1
    for ps in d["passages"]:
        r.check(
            ps["section"] is None or _valid(IDENT, ps["section"]), "inputs", f"{fid}: section shape"
        )
        for s in ps["sentences"]:
            # V14j: the document carries the stage-global short id the reply points at, body
            # order across passage boundaries (s1..sN), beside the unchanged 64-hex hash.
            r.check(s.get("sentence_id") == f"s{expected}", "inputs", f"{fid}: sentence_id")
            expected += 1
            r.check(
                s["sentence_hash"] == _sha(s["text"]) and len(s["text"]) <= 1000,
                "inputs",
                f"{fid}: sentence hash/length",
            )


def check_inputs(fx: Path, prompts: list[dict[str, Any]], r: Report) -> dict[str, Any]:
    docs: dict[str, Any] = {}
    for p in prompts:
        name = p["fixture_prefix"].split(".")[1]
        for i in range(1, N + 1):
            fid = f"{p['fixture_prefix']}{i:02d}"
            path = fx / name / f"{i:02d}.json"
            if not path.is_file():
                continue
            d = json.loads(path.read_text("utf-8"))
            docs[fid] = d
            r.check(d.get("input") == p["input_format"], "inputs", f"{fid}: input format")
            if name == "query_spec":
                _check_query_spec_input(fid, d, r)
            elif name == "write_up":
                _check_write_up_input(fid, d, r)
            elif name in ("transcription", "crop_check", "narration"):
                key = "page_id" if name == "transcription" else "crop_id"
                r.check(_valid(RID, d[key]) and d["page_number"] >= 1, "inputs", f"{fid}: ids")
            elif name == "extraction_profile":
                r.check(
                    _valid(RID, d["profile_id"])
                    and _valid(IDENT, d["query"]["material_class"])
                    and _valid(RID, d["paper"]["publication_id"]),
                    "inputs",
                    f"{fid}: ids",
                )
                r.check(
                    set(d["paper"]["outline"])
                    <= {
                        "abstract",
                        "introduction",
                        "methods",
                        "results",
                        "discussion",
                        "tables",
                        "figures",
                    },
                    "inputs",
                    f"{fid}: outline",
                )
            elif name == "extraction":
                _check_extraction_input(fid, d, r)
            elif name == "claim_set":
                r.check(_valid(RID, f"{d['publication_id']}.c99"), "inputs", f"{fid}: claim id")
                for s in d["sentences"]:
                    r.check(s["sentence_hash"] == _sha(s["text"]), "inputs", f"{fid}: hash")
    return docs


def check_references(
    refs: dict[str, Any], docs: dict[str, Any], prompts: list[dict[str, Any]], r: Report
) -> None:
    by_prefix = {p["fixture_prefix"]: CONTRACTS[p["contract_id"]] for p in prompts}
    for fid, d in docs.items():
        prefix = fid.rsplit(".", 1)[0] + "."
        model = by_prefix[prefix]
        ref = refs.get(fid)
        if ref is None:
            r.bad("reference", f"{fid}: no reference output")
            continue
        try:
            model.model_validate_json(json.dumps(ref))
            r.ok("reference")
        except Exception as exc:  # noqa: BLE001 - reported as a check failure
            r.bad("reference", f"{fid}: reference invalid: {exc}")
            continue
        name = prefix.split(".")[1]
        if name == "query_spec":
            r.check(ref["mode"] == d["mode"], "reference", f"{fid}: mode not copied")
            ids = {x["id"] for x in d["vocabulary"]["properties"]}
            used = {h.get("property") for h in ref["hard_filters"] if "property" in h}
            used |= {x["property"] for x in ref["preferences"] + ref["fuzzy_defaults"]}
            r.check(
                used <= ids and ref["material_class"] in d["vocabulary"]["material_classes"],
                "reference",
                f"{fid}: id outside vocabulary",
            )
        elif name == "write_up":
            ev = {e["evidence_id"] for e in d["evidence"]}
            r.check(
                all(set(s["evidence_ids"]) <= ev for s in ref["sentences"]),
                "reference",
                f"{fid}: cites unknown evidence",
            )
        elif name == "extraction":
            # V14j: the reference is the compact `martes.extraction_reply/1` document. It points
            # at a sentence by its stage-global short id; code owns the quote, the source block
            # and every record id, so the check is the id resolves and the property is asked for.
            sentences = {
                s.get("sentence_id"): s["text"] for p_ in d["passages"] for s in p_["sentences"]
            }
            r.check(
                all(
                    it["sentence_id"] in sentences
                    and it["property_id"] in d["profile"]["property_ids"]
                    for it in ref["items"]
                ),
                "reference",
                f"{fid}: sentence-id/profile rule",
            )
            r.check(len(ref["items"]) >= 1, "reference", f"{fid}: no extractable value")
        elif name == "claim_set":
            # `martes.claim_set/1` (S04 promotion, S10a fixture migration): the sentence link
            # moved to `source.sentence_hash`, the material text is `material_mention`, and the
            # claim id is the derived `clm_<32 hex>` form. The input envelope keeps its S-08
            # RecordId publication id; the reference's derived `pub_<32 hex>` id is not asserted
            # equal to it (the contract validates it), only the source link and the mention are.
            sentence_hashes = {s["sentence_hash"] for s in d["sentences"]}
            r.check(
                all(
                    c["source"]["sentence_hash"] in sentence_hashes
                    and _valid(MENTION, c["material_mention"])
                    for c in ref["claims"]
                ),
                "reference",
                f"{fid}: claim rule",
            )
            r.check(len(ref["claims"]) >= 1, "reference", f"{fid}: no claimable value")
        elif name in ("transcription", "crop_check", "narration", "extraction_profile"):
            key = {"transcription": "page_id", "extraction_profile": "profile_id"}.get(
                name, "crop_id"
            )
            r.check(ref[key] == d[key], "reference", f"{fid}: id not echoed")


SCAN_PATTERNS: Final = [
    ("canary", re.compile(r"canary", re.I)),
    ("openai-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{8,}")),
    ("aws key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("private key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    (
        "credential word",
        re.compile(r"(?i)\b(api[_-]?key|x-api-key|bearer|password|passwd|secret)\b"),
    ),
    ("credential variable", re.compile(r"\b(MARTES|LOGFIRE|OLLAMA|OPENAI|MP)_[A-Z_]+\b")),
    ("url", re.compile(r"(?i)\b(?:https?|ftp)://")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z.]{2,}")),
]
LONG_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]{32,}")
_SCHEMA_DIALECT: Final = '"$schema": "https://json-schema.org/draft/2020-12/schema"'


def scan(roots: list[Path], allowed_hex: set[str], r: Report) -> None:
    for root in roots:
        for f in sorted(root.rglob("*")):
            if not f.is_file() or f.suffix == ".pyc":
                continue
            text = f.read_text("utf-8")
            if f.name.endswith(".schema.json"):  # the one allowed URL: the JSON Schema dialect id
                text = text.replace(_SCHEMA_DIALECT, "")
            for label, pat in SCAN_PATTERNS:
                m = pat.search(text)
                # the match itself is not reported: a planted or real value never reaches output
                r.check(m is None, "scan", f"{f.name}: {label}")
            for m in LONG_TOKEN.finditer(text):
                tok = m.group(0)
                r.check(tok in allowed_hex, "scan", f"{f.name}: unexplained long token")


def _catalog_pins(pr: Path) -> set[str]:
    """The profile catalog's own declared pins: each is the sha256 of a profile file.

    Only the values the catalog itself declares are allowed -- never "any 64-hex". A tree without
    a catalog (a doctored copy) contributes nothing, so every other long token stays as strictly
    checked as before. The pins' match against the files is the reader's check, not this scan's.
    """
    catalog = pr / "extraction_profiles" / "index.json"
    if not catalog.is_file():
        return set()
    document: dict[str, Any] = json.loads(catalog.read_text(encoding="utf-8"))
    profiles: dict[str, dict[str, Any]] = document["profiles"]
    return {entry["sha256"] for entry in profiles.values()}


def run(pr: Path, fx: Path, schema_path: Path, refs: dict[str, Any]) -> Report:
    r = Report()
    entries = check_manifest(fx, schema_path, r)
    check_files(fx, entries, r)
    prompts = check_index(pr, r)
    check_prompts(pr, prompts, r)
    check_research_tree(pr, r)
    docs = check_inputs(fx, prompts, r)
    check_references(refs, docs, prompts, r)
    # 64-hex values are allowed only where they are a verifiable digest: a sentence hash equal
    # to sha256 of its own sentence (checked in 'inputs'), or a file digest in manifest, index or
    # the profile catalog.
    allowed = {e["sha256"] for e in entries.values()} | {p["sha256"] for p in prompts}
    allowed |= _catalog_pins(pr)
    for d in docs.values():
        for s in d.get("sentences", []):
            allowed.add(_sha(s["text"]))
        for ps in d.get("passages", []):
            for s in ps["sentences"]:
                allowed.add(_sha(s["text"]))
    scan([pr, fx], allowed, r)
    return r
