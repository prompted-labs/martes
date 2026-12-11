"""F-02 and the purity of C-16 ``rank`` (plan S-45, DoD 6): the same spec and snapshot give a
byte-identical rank list, whatever the order inputs arrive in and whatever the process, and the
package does no I/O, reads no clock and uses no randomness. Offline."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import random
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

import pytest

import martes.rank as rank_package
from martes.contracts import EvidenceRecord
from martes.contracts.dossier import Dossier, DossierProperty, HazardEvaluation, HazardFlag
from martes.contracts.query_spec import QuerySpec
from martes.contracts.rank_result import RankResult
from martes.evidence import EvidenceSnapshot, compute_snapshot_id
from martes.rank import RankOutcome, RankSettings
from martes.rank import rank as real_rank
from martes.rank import rank_outcome as real_rank_outcome
from martes.registry import package_registry
from martes.state import StoredEvidence

REGISTRY = package_registry()
PROVIDER = "materials_project"
ALL_PROPERTIES = REGISTRY.property_ids


class World(NamedTuple):
    """An evidence snapshot and the dossiers built over it (what ``rank`` is given)."""

    snapshot: EvidenceSnapshot
    dossiers: tuple[Dossier, ...]


@dataclass(frozen=True)
class Cand:
    candidate_id: str
    formula: str
    values: dict[str, float]
    conflicting: tuple[str, ...]
    hazard: str
    built: tuple[str, ...] | None


def cid(name: str) -> str:
    return f"cand:{name}"


def material(name: str, formula: str = "TiO2", /, **fields: Any) -> Cand:
    """A candidate. Keywords: ``hazard``, ``conflicting`` (property ids), ``built`` (property ids
    the dossier was built for); every other keyword is an observed property value."""
    hazard = str(fields.pop("hazard", "none"))
    conflicting = tuple(fields.pop("conflicting", ()))
    built = fields.pop("built", None)
    values = {p: float(v) for p, v in fields.items()}
    return Cand(
        cid(name), formula, values, conflicting, hazard, None if built is None else tuple(built)
    )


def evidence(
    record_id: str, formula: str, prop: str | None = None, value: float | None = None
) -> StoredEvidence:
    slot = prop or "composition"
    digest = hashlib.sha256(f"{record_id}|{slot}|{value}".encode()).hexdigest()
    registered = REGISTRY.get_property(prop) if prop else None
    return StoredEvidence(
        record=EvidenceRecord(
            evidence_id=f"db:{PROVIDER}:{digest[:16]}",
            kind="property" if prop else "composition",
            provider=PROVIDER,
            source_record_id=record_id,
            formula=formula,
            property=prop,
            value=value,
            unit=registered.unit if registered else None,
            database_version="2026.09.28",
            source_url=f"https://example.org/{record_id}",
            retrieved_at="2026-11-29T10:00:00Z",
            content_hash=digest,
        ),
        fetch_run_id="run1",
        anchor="x",
        body_sha256="c" * 64,
    )


def _hazard(cand: Cand, elements: list[str]) -> HazardEvaluation:
    flags = (
        []
        if cand.hazard == "none"
        else [
            HazardFlag(
                element=elements[0], entry_id=f"{elements[0]}:toxic", citation_id="cite:toxic"
            )
        ]
    )
    return HazardEvaluation(
        candidate_id=cand.candidate_id,
        list_sha256="a" * 64,
        mode="exclude" if cand.hazard == "excluded" else "caveat",
        mode_source="preset_default",
        status="clear" if cand.hazard == "none" else "flagged",
        flags=flags,
        outcome="none"
        if cand.hazard == "none"
        else ("excluded" if cand.hazard == "excluded" else "caveat"),
    )


def _dossier(cand: Cand, rows: list[StoredEvidence]) -> Dossier:
    composition = evidence(cand.candidate_id, cand.formula)
    rows.append(composition)
    properties: list[DossierProperty] = []
    for prop in ALL_PROPERTIES if cand.built is None else cand.built:
        unit = REGISTRY.get_property(prop).unit  # type: ignore[union-attr]
        if prop in cand.values:
            row = evidence(cand.candidate_id, cand.formula, prop, cand.values[prop])
            rows.append(row)
            properties.append(
                DossierProperty(
                    property=prop,
                    value=cand.values[prop],
                    unit=unit,
                    status="observed",
                    confidence="medium",
                    evidence_ids=[row.record.evidence_id],
                )
            )
        elif prop in cand.conflicting:
            two = [
                evidence(f"{cand.candidate_id}-{n}", cand.formula, prop, float(n)) for n in (1, 2)
            ]
            rows.extend(two)
            properties.append(
                DossierProperty(
                    property=prop,
                    value=None,
                    unit=unit,
                    status="conflicting",
                    confidence="low",
                    evidence_ids=[r.record.evidence_id for r in two],
                )
            )
        else:
            properties.append(
                DossierProperty(
                    property=prop,
                    value=None,
                    unit=unit,
                    status="missing",
                    confidence="none",
                    evidence_ids=[],
                )
            )
    elements = sorted(set(re.findall(r"[A-Z][a-z]?", cand.formula)))
    cited = {eid for p in properties for eid in p.evidence_ids}
    return Dossier(
        candidate_id=cand.candidate_id,
        formula=cand.formula,
        elements=elements,
        properties=properties,
        caveats=[],
        hazard=_hazard(cand, elements),
        missing_fields=[p.property for p in properties if p.status == "missing"],
        evidence_ids=sorted(cited | {composition.record.evidence_id}),
    )


def snapshot_of(*cands: Cand) -> World:
    rows: list[StoredEvidence] = []
    dossiers = tuple(_dossier(c, rows) for c in cands)
    pairs = [(r.record.evidence_id, r.record.content_hash) for r in rows]
    version = REGISTRY.registry_version
    snapshot = EvidenceSnapshot(compute_snapshot_id(pairs, version), version, tuple(rows))
    return World(snapshot, dossiers)


def rank(spec: QuerySpec, world: World, settings: RankSettings | None = None) -> RankResult:
    return real_rank(spec, world.snapshot, world.dossiers, settings)


def rank_outcome(
    spec: QuerySpec, world: World, settings: RankSettings | None = None
) -> RankOutcome:
    return real_rank_outcome(spec, world.snapshot, world.dossiers, settings)


def pref(
    prop: str, direction: str = "maximize", weight: float = 0.5, rule: str = "penalize"
) -> Any:
    return {"property": prop, "direction": direction, "weight": weight, "missing_rule": rule}


def rng(prop: str, lo: float | None = None, hi: float | None = None) -> Any:
    unit = REGISTRY.get_property(prop).unit  # type: ignore[union-attr]
    return {"kind": "property_range", "property": prop, "minimum": lo, "maximum": hi, "unit": unit}


def spec_of(filters: list[Any] | None = None, prefs: list[Any] | None = None) -> QuerySpec:
    return QuerySpec.model_validate(
        {
            "material_class": "oxide_dielectric",
            "hard_filters": filters or [],
            "preferences": prefs or [],
            "fuzzy_defaults": [],
            "mode": "triage",
        }
    )


def ids(result: Any) -> list[str]:
    return [c.canonical_id for c in result.ranked]


def crowd(seed: int, size: int) -> list[Cand]:
    r = random.Random(seed)  # noqa: S311 - a test generator, not a secret
    props = ("band_gap", "energy_above_hull", "dielectric_constant", "density", "number_of_sites")
    return [
        material(
            f"mp-{index:04d}",
            ("TiO2", "SrTiO3", "BaTiO3", "HfO2")[index % 4],
            hazard="excluded" if index % 37 == 0 else "none",
            **{p: round(r.uniform(0.0, 10.0), 3) for p in props if r.random() < 0.9},
        )
        for index in range(size)
    ]


PREFS = [
    pref("band_gap", "maximize", 0.3),
    pref("energy_above_hull", "minimize", 0.2),
    pref("dielectric_constant", "maximize", 0.2),
    pref("density", "minimize", 0.2, "ignore"),
    pref("number_of_sites", "minimize", 0.1, "ignore"),
]
FILTERS = [rng("band_gap", lo=1.0), {"kind": "element", "symbol": "Hf", "presence": "excluded"}]


def result_bytes(result: RankResult) -> bytes:
    return result.model_dump_json().encode()


def test_the_same_spec_and_snapshot_give_a_byte_identical_rank_list_hash() -> None:
    world = snapshot_of(*crowd(1, 80))
    spec = spec_of(FILTERS, PREFS)
    first, second = rank(spec, world), rank(spec, world)
    assert first.rank_list_hash == second.rank_list_hash
    assert result_bytes(first) == result_bytes(second)
    assert len(first.ranked) > 10 and first.exclusions and first.sensitivity
    rebuilt = rank(spec_of(FILTERS, PREFS), snapshot_of(*crowd(1, 80)))  # a separate construction
    assert result_bytes(rebuilt) == result_bytes(first)


def test_the_order_inputs_arrive_in_changes_nothing() -> None:
    cands = crowd(2, 60)
    spec = spec_of(FILTERS, PREFS)
    base = rank(spec, snapshot_of(*cands))
    for seed in range(5):
        r = random.Random(seed)  # noqa: S311 - a test generator, not a secret
        shuffled = cands[:]
        r.shuffle(shuffled)
        world = snapshot_of(*shuffled)
        rows = list(world.snapshot.records)
        r.shuffle(rows)
        reordered = World(
            EvidenceSnapshot(
                world.snapshot.snapshot_id, world.snapshot.registry_version, tuple(rows)
            ),
            world.dossiers,
        )
        assert result_bytes(rank(spec, reordered)) == result_bytes(base)
        prefs = PREFS[:]
        r.shuffle(prefs)
        assert result_bytes(rank(spec_of(FILTERS, prefs), world)) == result_bytes(base)


def test_the_hash_is_the_documented_digest_of_the_documented_fields() -> None:
    world = snapshot_of(*crowd(3, 30))
    outcome = rank_outcome(
        spec_of(FILTERS, PREFS), world, RankSettings(truncated_providers=["oqmd"])
    )
    result = outcome.result
    payload = {
        "label": "martes.rank_list/1",
        "snapshot": result.evidence_snapshot_id,
        "registry": result.registry_sha256,
        "ranked": [[c.rank, c.front, c.canonical_id, c.completeness] for c in result.ranked],
        "exclusions": [[e.canonical_id, e.reason_code, e.criterion] for e in result.exclusions],
        "truncated_providers": ["oqmd"],
        "dropped": [0, 0],
    }
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    assert result.rank_list_hash == hashlib.sha256(text.encode()).hexdigest()
    assert result.registry_sha256 == package_registry().tree_sha256
    assert result.evidence_snapshot_id == world.snapshot.snapshot_id


def test_any_change_to_what_the_ranking_depends_on_changes_the_hash() -> None:
    cands = crowd(4, 40)
    spec = spec_of(FILTERS, PREFS)
    base = rank(spec, snapshot_of(*cands)).rank_list_hash
    nudged = [
        *cands[:-1],
        material(cands[-1].candidate_id.removeprefix("cand:"), **{"band_gap": 9.99}),
    ]
    assert rank(spec, snapshot_of(*nudged)).rank_list_hash != base  # another snapshot
    assert rank(spec_of(FILTERS[:1], PREFS), snapshot_of(*cands)).rank_list_hash != base  # filters
    swapped = [pref("band_gap", "minimize", 0.3), *PREFS[1:]]
    assert rank(spec_of(FILTERS, swapped), snapshot_of(*cands)).rank_list_hash != base  # direction


_CHILD = """
import json, sys
from martes.contracts.dossier import Dossier
from martes.contracts.query_spec import QuerySpec
from martes.evidence import EvidenceSnapshot
from martes.rank import rank
from martes.state import StoredEvidence

data = json.load(open(sys.argv[1]))
snapshot = EvidenceSnapshot(
    data["snapshot_id"],
    data["registry_version"],
    tuple(StoredEvidence.model_validate(r) for r in data["rows"]),
)
dossiers = [Dossier.model_validate(d) for d in data["dossiers"]]
result = rank(QuerySpec.model_validate(data["spec"]), snapshot, dossiers)
print(result.rank_list_hash)
print(result.model_dump_json())
"""


def test_the_hash_does_not_depend_on_the_process_or_its_hash_seed(tmp_path: Path) -> None:
    world = snapshot_of(*crowd(5, 50))
    spec = spec_of(FILTERS, PREFS)
    here = rank(spec, world)
    document = tmp_path / "in.json"
    document.write_text(
        json.dumps(
            {
                "snapshot_id": world.snapshot.snapshot_id,
                "registry_version": world.snapshot.registry_version,
                "rows": [r.model_dump(mode="json") for r in world.snapshot.records],
                "dossiers": [d.model_dump(mode="json") for d in world.dossiers],
                "spec": spec.model_dump(mode="json"),
            }
        )
    )
    source = Path(rank_package.__file__).resolve().parents[2]
    for seed in ("0", "1", "4242"):
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(source)}
        done = subprocess.run(  # noqa: S603 - the test interpreter running a fixed script
            [sys.executable, "-c", _CHILD, str(document)],
            capture_output=True,
            text=True,
            check=True,
            cwd=tmp_path,
            env=env,
            timeout=120,
        )
        lines = done.stdout.splitlines()
        assert lines[0] == here.rank_list_hash
        assert lines[1] == here.model_dump_json()


def test_a_thousand_candidates_rank_and_the_contract_caps_are_reported() -> None:
    world = snapshot_of(*crowd(6, 1200))
    outcome = rank_outcome(spec_of([], PREFS), world)
    assert len(outcome.result.ranked) == 1000 and outcome.dropped_ranked > 0
    assert not outcome.candidate_set_complete
    assert [c.rank for c in outcome.result.ranked] == list(range(1, 1001))
    again = rank_outcome(spec_of([], PREFS), world)
    assert again.result.rank_list_hash == outcome.result.rank_list_hash


# --- purity: no I/O, no clock, no randomness ----------------------------------------------------

_BANNED_MODULES = {
    "os",
    "sys",
    "io",
    "time",
    "datetime",
    "random",
    "secrets",
    "uuid",
    "pathlib",
    "shutil",
    "tempfile",
    "glob",
    "socket",
    "ssl",
    "subprocess",
    "threading",
    "multiprocessing",
    "asyncio",
    "sqlite3",
    "logging",
    "urllib",
    "http",
    "httpx",
    "requests",
    "json5",
}
_BANNED_MARTES = {"martes.state", "martes.obs", "martes.egress", "martes.evidence", "martes.llm"}
_BANNED_CALLS = {"open", "print", "input", "exec", "eval", "compile", "__import__", "getattr"}


def _module_files() -> list[Path]:
    return sorted(Path(rank_package.__file__).resolve().parent.glob("*.py"))


def _runtime_imports(tree: ast.Module) -> list[str]:
    found: list[str] = []

    def visit(nodes: list[ast.stmt], guarded: bool) -> None:
        for node in nodes:
            if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.dump(node.test):
                visit(node.orelse, guarded)
                continue
            if isinstance(node, ast.Import) and not guarded:
                found.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and not guarded and node.module:
                found.append(node.module)
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.stmt) and not isinstance(child, ast.If):
                    visit([child], guarded)

    visit(tree.body, False)
    return found


@pytest.mark.parametrize("path", _module_files(), ids=lambda p: p.name)
def test_no_rank_module_does_io_reads_a_clock_or_draws_a_random_number(path: Path) -> None:
    tree = ast.parse(path.read_text())
    for name in _runtime_imports(tree):
        top = name.split(".")[0]
        assert top not in _BANNED_MODULES, f"{path.name} imports {name}"
        assert not any(name == m or name.startswith(m + ".") for m in _BANNED_MARTES), (
            f"{path.name} imports {name} at run time"
        )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in _BANNED_CALLS, f"{path.name} calls {node.func.id}"
        if isinstance(node, ast.Global | ast.Nonlocal):
            raise AssertionError(f"{path.name} keeps mutable state")


def test_the_scan_itself_sees_a_violation() -> None:
    tree = ast.parse("import time\nfrom martes.state import x\nif TYPE_CHECKING:\n    import os\n")
    assert _runtime_imports(tree) == ["time", "martes.state"]
