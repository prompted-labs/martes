"""The M2 research-loop repair harness: the real S-97 path, offline (R3; ruling §3).

Every function here runs code, never a live service. The run path is ``run_research`` itself;
the S-94 tools, the brief acceptance check and the state schema are the shipped ones. Only the
model's replies (``TestModel``), the search/scholarly/acquisition collaborators and the database
fetch are scripted. The unit orchestrate conftest's fakes are loaded **by path** under this
package's own module name, the same reuse ``proving.cases.m2_fixtures.research_world`` makes, so
there is one fake daemon rather than two that drift.

**What a green result does not prove.** It proves the code path. It cannot prove that a live
provider follows the angle rule, that the five historical children died for the attributed
reasons, or that an acquired paper came from this loop's nomination. Those stay attestation-grade
(ruling §3 "Stays attestation-grade").
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from pydantic_ai.models.test import TestModel
from pydantic_ai.usage import RequestUsage

from martes.acquire import DoiVerification
from martes.agents.helpers.runtime import HelperRunState
from martes.agents.helpers.scholarly import ScholarlyRecord
from martes.audit import AuditWriter
from martes.contracts import Brief, ResearchPlan
from martes.contracts.research_plan import AngleTask, PlannedProperty
from martes.contracts.result_v2 import AcquisitionRow
from martes.egress import load_package_policy
from martes.egress.robots import RobotsDecision
from martes.egress.services import SearchResults
from martes.evidence import EvidenceSnapshot, FetchOutcome
from martes.evidence.fetch import SourceStatus
from martes.llm.ledger import CallTimer
from martes.llm.model import LedgeredModel
from martes.llm.prompts import package_prompt_registry
from martes.orchestrate.research import ResearchServices, _angle_document, run_research
from martes.orchestrate.spend import SpendMeter, package_price_table
from martes.policy import load_policy_data
from martes.state import (
    Database,
    ensure_brief_outcome_schema,
    prepare_data_directory,
    read_brief_outcomes_for_run,
    read_briefs_for_run,
)

__all__ = [
    "DOI",
    "MARTES_ROOT",
    "NominatedSite",
    "PROPERTY",
    "RepairChild",
    "Scenario",
    "angle_document_report",
    "cloud_price",
    "mint_free_problems",
    "nominated_sites",
    "run_scenario",
    "settle_usage_report",
]

def _martes_root() -> Path:
    """The ``martes/`` package root, found by the one directory that holds ``src/martes``.

    Not a fixed ``parents[N]``: this harness sits under ``cases/selftest/m2_repair/``, and a
    fixed depth is exactly what a move breaks. Walking up to the directory that owns
    ``src/martes`` keeps the harness independent of its nesting.
    """
    for parent in Path(__file__).resolve().parents:
        if (parent / "src" / "martes").is_dir():
            return parent
    raise RuntimeError("the martes root could not be located")


MARTES_ROOT: Path = _martes_root()
_UNIT_CONFTEST: Path = MARTES_ROOT / "tests" / "unit" / "orchestrate" / "conftest.py"
_POLICY_FIXTURE: Path = MARTES_ROOT / "tests" / "unit" / "policy" / "fixture_data"
_SRC: Path = MARTES_ROOT / "src" / "martes"
_MODULE = "proving_m2_repair_orchestrate_conftest"

PROPERTY = "energy_above_hull"
DOI = "10.1234/abc.def"


def _unit_fakes() -> Any:
    """The unit orchestrate conftest, loaded once under this module's own name."""
    loaded = sys.modules.get(_MODULE)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(_MODULE, _UNIT_CONFTEST)
    if spec is None or spec.loader is None:
        raise RuntimeError("the unit orchestrate conftest could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE] = module
    spec.loader.exec_module(module)
    return module


def _templates() -> tuple[Any, ...]:
    from martes.agents.helpers.templates import registered_templates

    return registered_templates()


def _plan() -> ResearchPlan:
    return ResearchPlan(
        properties=[
            PlannedProperty(
                property=PROPERTY,
                angle_tasks=[
                    AngleTask(angle=template.angle, focus=template.focus, task=template.task)
                    for template in _templates()
                ],
            )
        ]
    )


def _briefs() -> dict[str, Brief]:
    return {
        template.angle: Brief(
            angle=template.angle,
            summary_text="No fetched page had usable content.",
            nominated_dois=[],
        )
        for template in _templates()
    }


class _StubFetcher:
    """The database fetch: one ok source and no evidence rows (the arm's denominator)."""

    async def fetch(
        self,
        spec: Any,
        *,
        run_id: str,
        database: Any,
        preset_required_elements: Any = (),
        clock: float | None = None,
    ) -> FetchOutcome:
        return FetchOutcome(
            run_id=run_id,
            sources=(
                SourceStatus(
                    provider="materials_project",
                    required=True,
                    status="ok",
                    reason_code=None,
                    database_version="2026.09.28",
                    record_count=0,
                    truncated=False,
                ),
            ),
            evidence_count=0,
        )


class _FakeSearch:
    async def search(self, query: Any, *, count: int, offset: int = 0) -> SearchResults:
        return SearchResults(query_id="q-1", results=())


class _FakeScholarly:
    def __init__(self, records: Sequence[ScholarlyRecord] = ()) -> None:
        self.records = tuple(records)
        self.calls = 0

    async def search(self, query: Any, *, rows: int = 5) -> Any:
        self.calls += 1
        return type("Page", (), {"query_id": "b" * 32, "records": self.records})()


class _FakeAcquisition:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
        self.calls.append(doi)
        return AcquisitionRow(
            doi=doi, state="abstract_only", doi_verified_by=["crossref"], oa_status=None
        )

    async def verify_and_resolve(self, doi: str) -> DoiVerification:
        # No OA copy: crossref verified the DOI, no open-access record — the same facts its
        # ``abstract_only`` acquisition row carries.
        return DoiVerification(doi=doi, verified_by="crossref")


async def _observe(_port: int) -> Any:
    from martes.llm.listen import ListenReport

    return ListenReport(port=19999, addresses=("127.0.0.1",), non_loopback=())


class RepairChild(TestModel):
    """One helper child: a scripted brief, an optional per-child error, and summed usage.

    ``settle_usage`` is the production ``LedgeredModel``'s contract (idempotent: the first call
    returns the child's summed usage, every later call returns ``None``). A test therefore
    proves both that a child which raised before its caller billed is billed at the boundary,
    and that a child already billed is not billed again.
    """

    def __init__(
        self,
        *,
        prompt: Any,
        binding: Any,
        brief: Brief,
        call_tools: Sequence[str],
        error: BaseException | None,
        paid: tuple[int, int],
    ) -> None:
        super().__init__(call_tools=list(call_tools), custom_output_args=brief)
        self._prompt = prompt
        self._binding = binding
        self._error = error
        self._paid = paid
        self.settle_calls = 0
        self._settled = False

    def gen_tool_args(self, tool_def: Any) -> Any:
        # The one element symbol the run's QuerySpec carries: always a vocabulary member.
        return {"terms": ["O"]}

    async def request(self, *args: Any, **kwargs: Any) -> Any:
        if self._error is not None:
            raise self._error
        return await super().request(*args, **kwargs)

    def settle_usage(self) -> tuple[int, int] | None:
        self.settle_calls += 1
        if self._settled:
            return None
        self._settled = True
        return self._paid

    @property
    def model(self) -> Any:
        return self

    @property
    def prompt(self) -> Any:
        return self._prompt

    @property
    def binding(self) -> Any:
        return self._binding

    @property
    def output_mode(self) -> str:
        return "tool"


@dataclass(frozen=True)
class Scenario:
    """One scripted run's observable facts, read back from the database and the outcome."""

    raised: str | None
    rows: tuple[tuple[str, str, str, str | None], ...]
    """``(angle_id, outcome, reason_code, error_type)`` per child-outcome row, in order."""
    brief_rows: int
    nominated: tuple[str, ...]
    cloud_helpers_usd: float | None
    fixed_cloud_usd: float
    helpers_tag: str
    settle_calls: tuple[tuple[str, int], ...]

    def child_usd(self, input_tokens: int, output_tokens: int) -> float:
        """What the meter charges for one child's ``(input, output)`` tokens."""
        return cloud_price(self.helpers_tag, input_tokens, output_tokens)


def cloud_price(tag: str, input_tokens: int, output_tokens: int) -> float:
    """What the run's meter bills for one call's tokens, at the configured tag."""
    return SpendMeter(1.0, package_price_table()).add(tag, input_tokens, output_tokens)


def run_scenario(
    tmp_path: Path,
    *,
    briefs: Mapping[str, Brief] | None = None,
    records: Sequence[ScholarlyRecord] = (),
    call_tools: Sequence[str] = (),
    error: BaseException | None = None,
    paid: tuple[int, int] = (0, 0),
    run_id: str = "r3res",
) -> Scenario:
    """Run the real research path once over the scripted collaborators.

    ``error`` is raised by **every** child's model when set; ``paid`` is each child's summed
    usage. A child that raises is still billed at the boundary if its seam reports usage.
    """
    fakes = _unit_fakes()
    root = tmp_path / "run"
    config = fakes.site_config(root)
    directory = prepare_data_directory(root / "data")
    database = Database.open(directory)
    models: dict[str, RepairChild] = {}
    chosen_briefs = dict(briefs) if briefs is not None else _briefs()
    outcome: Any | None = None
    raised: str | None = None
    try:
        key = fakes.provision_key(root / "keys" / "audit.key", data_dir=directory.root)
        audit = AuditWriter(database, key)
        daemon = fakes.FakeDaemon(config)
        daemon.writeup = lambda _document: _plan()

        def child_model(daemon_: Any, template: Any) -> RepairChild:
            model = RepairChild(
                prompt=package_prompt_registry().get(template.prompt_id),
                binding=daemon_.registry.binding("helpers"),
                brief=chosen_briefs[template.angle],
                call_tools=call_tools,
                error=error,
                paid=paid,
            )
            models[template.angle] = model
            return model

        async def open_daemon() -> Any:
            return daemon

        services = ResearchServices(
            database=database,
            audit=audit,
            key=key,
            fetcher=_StubFetcher(),
            open_daemon=open_daemon,
            braves=cast(Any, _FakeSearch()),
            scholarly=cast(Any, _FakeScholarly(records)),
            acquire=_FakeAcquisition(),
            policy=load_package_policy(),
            robots=RobotsDecision(max_wait_seconds=1.0),
            child_model=child_model,
            observe_listeners=_observe,
            policy_data=load_policy_data(_POLICY_FIXTURE),
        )
        try:
            outcome = asyncio.run(
                run_research("request", config=config, services=services, run_id=run_id)
            )
        except Exception as exc:  # the harness records the raise, it does not hide it
            raised = type(exc).__name__

        # ``run_research`` ensures both surfaces; the explicit call keeps a read valid even
        # when the run raised before its first child.
        ensure_brief_outcome_schema(database)
        rows = tuple(
            (row.angle_id, row.outcome, row.reason_code, row.error_type)
            for row in read_brief_outcomes_for_run(database, run_id)
        )
        brief_rows = read_briefs_for_run(database, run_id)
        helpers = daemon.registry.binding("helpers")
        tag = helpers.tag or ""
        fixed = cloud_price(tag, *daemon.interpret_tokens) + cloud_price(
            tag, *daemon.writeup_tokens
        )
        return Scenario(
            raised=raised,
            rows=rows,
            brief_rows=len(brief_rows),
            nominated=() if outcome is None else outcome.nominated,
            cloud_helpers_usd=(
                None
                if outcome is None
                else outcome.result.coverage.spend_used.cloud_helpers_usd
            ),
            fixed_cloud_usd=fixed,
            helpers_tag=tag,
            settle_calls=tuple(
                sorted((angle, model.settle_calls) for angle, model in models.items())
            ),
        )
    finally:
        database.close()


def _snapshot() -> EvidenceSnapshot:
    return EvidenceSnapshot(snapshot_id="b" * 64, registry_version="v", records=())


def _empty_state(database: Database, key: Any) -> HelperRunState:
    return HelperRunState(
        run_id="r3doc",
        policy=load_package_policy(),
        audit=AuditWriter(database, key),
        robots=RobotsDecision(max_wait_seconds=1.0),
        braves=cast(Any, _FakeSearch()),
        scholarly=cast(Any, _FakeScholarly(())),
        shared_terms=frozenset(),
        formulas=frozenset(),
        element_symbols=frozenset(),
        search_count=5,
    )


def angle_document_report(tmp_path: Path, *, records: int = 2, pages: int = 2) -> tuple[Any, Any]:
    """The document for child 1 (nothing collected) and for child 2 (child 1's material).

    **Honest constraint, preserved.** ``_angle_document`` is built per child **before** that
    child runs, so the document a child receives carries the material **earlier** children
    already collected; the child's own records arrive later through its tool returns. This
    returns ``(before, after)`` where ``after`` is built once ``records``/``pages`` have been
    appended, which is exactly what the next child is handed.
    """
    fakes = _unit_fakes()
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    try:
        key = fakes.provision_key(tmp_path / "keys" / "audit.key", data_dir=directory.root)
        state = _empty_state(database, key)
        template = _templates()[0]
        before = json.loads(
            _angle_document(
                property_id=PROPERTY,
                unit="eV",
                template=template,
                state=state,
                snapshot=_snapshot(),
            )
        )
        for index in range(1, records + 1):
            state.scholarly_records.append(
                ScholarlyRecord(doi=f"10.1234/record.{index}", title=f"A paper {index}")
            )
        for index in range(1, pages + 1):
            state.next_page(f"The measured band gap is {index}.0 eV.")
        after = json.loads(
            _angle_document(
                property_id=PROPERTY,
                unit="eV",
                template=template,
                state=state,
                snapshot=_snapshot(),
            )
        )
        return before, after
    finally:
        database.close()


# ------------------------------------------------------------------ the DOI-minting scan


@dataclass(frozen=True)
class NominatedSite:
    """One ``.nominated`` / ``.nominated_dois`` reference in the product source."""

    path: str
    function: str
    attribute: str
    lineno: int
    mutation: bool


_ATTRIBUTES = frozenset({"nominated", "nominated_dois"})


class _NominatedVisitor(ast.NodeVisitor):
    """Collect every ``.nominated``/``.nominated_dois`` reference with its enclosing function."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.functions: list[str] = []
        self.sites: list[NominatedSite] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append(node.name)
        self.generic_visit(node)
        self.functions.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in _ATTRIBUTES:
            self.sites.append(
                NominatedSite(
                    path=self.path,
                    function=self.functions[-1] if self.functions else "<module>",
                    attribute=node.attr,
                    lineno=node.lineno,
                    mutation=False,
                )
            )
        self.generic_visit(node)


def _mutation_lines(module: ast.Module) -> set[int]:
    """Lines of a call that mutates a ``.nominated`` collection (``append`` and friends)."""
    lines: set[int] = set()
    for node in ast.walk(module):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"append", "extend", "insert", "remove"}
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "nominated"
        ):
            lines.add(node.lineno)
    return lines


def nominated_sites(root: Path | None = None) -> tuple[NominatedSite, ...]:
    """Every ``.nominated``/``.nominated_dois`` reference, with its enclosing function.

    The path is relative to the package root (``src/martes``), so the pin does not move when a
    line moves. A mutation is a ``.nominated`` receiver of ``append``/``extend``/``insert``.
    """
    base = _SRC if root is None else root
    found: list[NominatedSite] = []
    for path in sorted(base.rglob("*.py")):
        module = ast.parse(path.read_text(encoding="utf-8"))
        relative = str(path.relative_to(base))
        visitor = _NominatedVisitor(relative)
        visitor.visit(module)
        mutation_lines = _mutation_lines(module)
        found.extend(
            NominatedSite(
                path=site.path,
                function=site.function,
                attribute=site.attribute,
                lineno=site.lineno,
                mutation=site.lineno in mutation_lines,
            )
            for site in visitor.sites
        )
    return tuple(found)


_EXPECTED_ACCESS = frozenset(
    {
        ("agents/helpers/briefs.py", "accept_brief"),
        ("state/brief_schema.py", "write_brief"),
        ("orchestrate/research.py", "_acquire_all"),
        ("orchestrate/research.py", "_execute"),
        ("orchestrate/research.py", "_nominate"),
    }
)


def _mutation_appends_brief_dois(root: Path) -> bool:
    """Whether the one ``.nominated`` mutation appends the loop variable of a brief-DOI loop.

    This is the semantic half of the pin: a fourth writer that appended a search result would
    pass a bare "three sites" count only if it replaced this one; appending anything other than
    ``doi`` from ``for doi in brief.nominated_dois`` fails here.
    """
    module = ast.parse((root / "orchestrate" / "research.py").read_text(encoding="utf-8")) if (
        root / "orchestrate" / "research.py"
    ).is_file() else None
    if module is None:
        return False
    for node in ast.walk(module):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name != "_nominate":
            continue
        for inner in ast.walk(node):
            if not isinstance(inner, ast.For):
                continue
            iterable = inner.iter
            brief_loop = (
                isinstance(iterable, ast.Attribute)
                and iterable.attr == "nominated_dois"
                and isinstance(iterable.value, ast.Name)
                and iterable.value.id == "brief"
            )
            if not brief_loop:
                continue
            for statement in inner.body:
                for call in ast.walk(statement):
                    if (
                        isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "append"
                        and isinstance(call.func.value, ast.Attribute)
                        and call.func.value.attr == "nominated"
                        and len(call.args) == 1
                        and isinstance(call.args[0], ast.Name)
                        and call.args[0].id == "doi"
                    ):
                        return True
    return False


def mint_free_problems(root: Path | None = None) -> list[str]:
    """Every way the source departs from "no code path mints a DOI".

    Empty means the invariant holds: the only ``.nominated`` mutation is the collection loop in
    ``_nominate``, it appends the loop variable of ``for doi in brief.nominated_dois``, no
    assignment writes a ``.nominated`` attribute, and every reference sits in the five expected
    functions across three files.
    """
    base = _SRC if root is None else root
    problems: list[str] = []
    sites = nominated_sites(base)
    observed = {(site.path, site.function) for site in sites}
    if observed != _EXPECTED_ACCESS:
        problems.append(f"nominated references moved: {sorted(observed ^ _EXPECTED_ACCESS)}")
    mutations = [site for site in sites if site.mutation]
    if len(mutations) != 1:
        problems.append(f"expected exactly one .nominated mutation, found {len(mutations)}")
    elif (mutations[0].path, mutations[0].function) != (
        "orchestrate/research.py",
        "_nominate",
    ):
        problems.append(
            f"the .nominated mutation moved to {mutations[0].path}:{mutations[0].function}"
        )
    if not _mutation_appends_brief_dois(base):
        problems.append(
            "the .nominated mutation does not append a brief.nominated_dois element"
        )
    for path in sorted(base.rglob("*.py")):
        module = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(module):
            targets: list[ast.expr] = []
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                targets = [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr in _ATTRIBUTES:
                    problems.append(
                        f"{path.relative_to(base)}:{node.lineno} assigns .{target.attr}"
                    )
    return problems


# ------------------------------------------------------------------ the production settlement


class _RecordingLedger:
    """A stand-in for ``CallLedger`` that records rows and touches no database."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def record(self, **fields: Any) -> int:
        self.rows.append(fields)
        return len(self.rows)


def settle_usage_report(
    tmp_path: Path,
) -> tuple[tuple[int, int] | None, tuple[int, int] | None, int, int]:
    """The production ``LedgeredModel``'s summed usage and its idempotence.

    ``_record`` is the one path every admitted request takes, so its accumulation is what
    ``settle_usage`` returns. A failed record (``reason_code`` set) must add nothing. Returns
    ``(first, second, row_count, failed_rows)``.
    """
    fakes = _unit_fakes()
    config = fakes.site_config(tmp_path / "site")
    registry = fakes.FakeDaemon(config).registry
    binding = registry.binding("helpers")
    prompt = package_prompt_registry().get(_templates()[0].prompt_id)
    ledger = _RecordingLedger()
    model = LedgeredModel(
        TestModel(),
        binding=binding,
        prompt=prompt,
        output_mode="tool",
        ledger=cast(Any, ledger),
    )
    model._record(
        "r3settle", CallTimer.start(), RequestUsage(input_tokens=7, output_tokens=3), None
    )
    model._record(
        "r3settle", CallTimer.start(), RequestUsage(input_tokens=11, output_tokens=5), None
    )
    model._record("r3settle", CallTimer.start(), None, "model_call_failed")
    first = model.settle_usage()
    second = model.settle_usage()
    rows = len(ledger.rows)
    failed = sum(1 for row in ledger.rows if row.get("reason_code") is not None)
    return first, second, rows, failed
