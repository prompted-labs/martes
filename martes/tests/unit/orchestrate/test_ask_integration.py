"""``martes ask`` end to end over real local stores, offline.

The tests drive the registered command through ``martes.cli.run``, so argument parsing, the
configuration load, logging, the research refusal, the production service composition
(``open_ask_services``), the run, the reports and the exit code are all the product's own. Real
here: a SQLite database, an embedded Oxigraph graph and a Qdrant store kept on disk under the
test's temporary directory, all in the data directory the command is configured with; the
Materials Project / OPTIMADE evidence fetcher; the spend meter, the audit chain, the policy gate
over the package policy; the paper reads, the validators and the renderers. Fixture publications
are written through the product's own writers (``expand_graph``, ``expand_claims``,
``publish_quads``, ``VectorStore.upsert`` and the publication and retraction tables), and every
id, material, number and sentence is invented.

Doubles, and only these:

* the model daemon (``ScriptedDaemon``): ``DaemonClient.start`` is replaced, so no connection is
  opened. The double *is a* ``DaemonClient``, so the production embedding binding runs unchanged.
  It classifies through the shared offline classifier script, answers the interpret and answer
  calls from a script, embeds one fixed vector, and records every call it receives;
* the structure-database clients (``ScriptedMaterialsProject`` and ``ScriptedOptimade``), which
  stand where ``ProductionFetcher`` builds the network clients;
* the Qdrant address: ``chain.open_paper_stores`` is the one place the product builds the vector
  client, and it dials a fixed local address. Here that one construction opens a store on disk
  in the test directory (``QdrantClient(path=...)``) instead, so the operator's server and its
  collections are never touched. The unreachable-store test leaves the client alone and moves
  the port to one nothing listens on.

Two product functions are wrapped to be observed and are still called: ``open_ask_services`` (the
openings are counted) and ``read_paper_evidence`` (what it returned is kept).

The configuration uses the container deployment profile, whose bind check is "not observed by
the engine": it keeps the operating system's socket table out of the test. The bare-host check
has its own tests (``test_orchestrate_bind_check``).

What these tests prove that no other test does -- the unit tests drive ``run_ask`` or the command
with injected services, and ``test_compose_ask`` wraps the production composition to add doubles
to it:

* the whole command over the production composition, with the stores the run reads written by
  the product's own writers, through to three files on disk, their modes and their contents;
* a statement canary: the claim's sentence reaches the answer prompt (it is on the daemon double)
  and no file, output stream, log record or database table;
* a retracted publication and a committed publication about something else, both in the real
  stores, reach neither the prompt nor an answer;
* a citation of a claim that exists in the stores and was returned by the paper read, but is not
  a member of the run's snapshot, is refused;
* the same question over the same stores twice, and both configured styles.
"""

from __future__ import annotations

import gc
import json
import logging
import os
import re
import socket
import stat
from collections.abc import Iterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest
from pyoxigraph import Quad
from qdrant_client import QdrantClient
from test_ask import (
    MARKDOWN,
    ClaimSpec,
    PaperSpec,
    QueryRecorder,
    ValueSpec,
    committed_publication,
    doi_of,
    expand_claims,
    expand_graph,
    extracted,
    identity,
    paper_spec,
    point_for,
    pub_id,
    publication_graph_iri,
    retract,
    sha,
    staged_publication,
    stated,
    unit_vector,
    value_id,
    write_publication,
)

from martes import cli
from martes.cli import ask as ask_cli
from martes.config import ConfigSources, LoadedConfig
from martes.contracts import RequestDerived
from martes.contracts.answer import Answer, AnswerSentence
from martes.contracts.query_spec import AskTarget, FormulaSelector
from martes.contracts.result_v3 import AnswerOutcome, MasterResultV3
from martes.contracts.vocabulary_query import VocabularyQuery
from martes.egress.services import MaterialsProjectPage, OptimadePage
from martes.fusion.paper_evidence import PaperEvidenceRead, read_paper_evidence
from martes.fusion.published_set import resolve_published_set
from martes.graph.store import GraphStore
from martes.llm import (
    ChatResult,
    DaemonClient,
    DocumentPass,
    GatePass,
    OutputMode,
    RenderPass,
    StructuredInputPass,
)
from martes.llm.classifier import ClassifierReply
from martes.llm.embeddings import EmbeddingResult
from martes.obs import counters_snapshot
from martes.orchestrate import chain, compose
from martes.orchestrate.ask import ANSWER_PROMPT, INTERPRET_PROMPT, AskServices
from martes.registry import package_registry
from martes.render.assemble import master_result_hash, parse_master_result
from martes.state import Database, acquire_engine_lock
from martes.state.datadir import prepare_data_directory
from martes.state.retraction_schema import ensure_retraction_schema
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.store import CLAIMS_COLLECTION, PendingPoint, VectorStore

# ----------------------------------------------------------------------- the invented papers

TARGET_FORMULA = "Rb2Sn3Te5"
TARGET_KEY = "Rb2|Sn3|Te5"
OTHER_FORMULA = "Ca2Mo5Zr3"
OTHER_KEY = "Ca2|Mo5|Zr3"

# A word that occurs only in the statement of the claim the run is meant to cite. The statements
# of the claims that must stay out of the prompt carry a different word.
STATEMENT_CANARY = "QUILLFOX"
STRANGER_CANARY = "MARBLEHOLD"

PUBLISHED_VALUE = 1.83
RETRACTED_VALUE = 7.31
OTHER_MATERIAL_VALUE = 5.62
OTHER_PROPERTY_VALUE = 2.17

# Paper 21: committed; its claim states the target material's band gap. This is the claim a
# correct answer cites.
PUBLISHED = PaperSpec(
    21,
    {1: TARGET_KEY},
    values=(ValueSpec(301, 1, PUBLISHED_VALUE, "eV", "band_gap"),),
    claims=(ClaimSpec(201, 1, PUBLISHED_VALUE, "eV", "band_gap", angle=0.10),),
    statements={
        201: f"In the {STATEMENT_CANARY} sample the measured band gap is {PUBLISHED_VALUE} eV."
    },
)
# Paper 22: committed, about something else: one claim states the band gap of another material,
# one states another property of the target material.
ELSEWHERE = PaperSpec(
    22,
    {1: OTHER_KEY, 2: TARGET_KEY},
    values=(
        ValueSpec(302, 1, OTHER_MATERIAL_VALUE, "eV", "band_gap"),
        ValueSpec(303, 2, OTHER_PROPERTY_VALUE, "1", "refractive_index"),
    ),
    claims=(
        ClaimSpec(202, 1, OTHER_MATERIAL_VALUE, "eV", "band_gap", angle=0.20),
        ClaimSpec(203, 2, OTHER_PROPERTY_VALUE, "1", "refractive_index", angle=0.05),
    ),
    statements={
        202: f"The {STRANGER_CANARY} sample shows a band gap of {OTHER_MATERIAL_VALUE} eV.",
        203: f"The {STRANGER_CANARY} film has a refractive index of {OTHER_PROPERTY_VALUE}.",
    },
)
# Paper 23: committed and then retracted. Its claim is about the target material and property,
# and its vector is the query vector exactly, so a read that ignored the retraction would return
# it first.
RETRACTED = PaperSpec(
    23,
    {1: TARGET_KEY},
    values=(ValueSpec(304, 1, RETRACTED_VALUE, "eV", "band_gap"),),
    claims=(ClaimSpec(204, 1, RETRACTED_VALUE, "eV", "band_gap", angle=0.0),),
    statements={
        204: f"The {STRANGER_CANARY} crystal has a band gap of {RETRACTED_VALUE} eV.",
    },
)
PAPERS = (PUBLISHED, ELSEWHERE, RETRACTED)


def clm(n: int) -> str:
    return f"clm_{n:032x}"


def val(n: int) -> str:
    return str(value_id(n))


PUBLISHED_VALUE_ITEM = val(301)
PUBLISHED_CLAIM = clm(201)
OTHER_MATERIAL_CLAIM = clm(202)
OTHER_PROPERTY_CLAIM = clm(203)
RETRACTED_CLAIM = clm(204)

TARGET = AskTarget(selector=FormulaSelector(formula=TARGET_FORMULA), property_id="band_gap")
# Words of the question that belong to no registry name, formula or fixture: if one of them is
# found in an embedded text, a file or the answer prompt, the question leaked.
QUESTION_NONCE = "ZQINTEGNONCE7741"
QUESTION_WORDS = (QUESTION_NONCE, "Kindly", "tabulate", "reading")
QUESTION = f"Kindly tabulate the {QUESTION_NONCE} reading of the {TARGET_FORMULA} band gap."
RESEARCH_OFF = "[research]\nenabled = false\n"
ASK_FLAGS = ("--format", "md", "--verbosity", "full")
CLASSIFIER_ENVIRON_KEY = "MARTES_OLLAMA_URL"
PLACEHOLDER_MP_KEY = "placeholder-not-a-credential"
CONTAINER_HOST = "host.docker.internal"


def sentence_about(formula: str, value: float) -> str:
    return f"{formula} has a band gap of {value} eV."


def answer_citing(text: str, *ids: str) -> Answer:
    return Answer(
        sentences=[AnswerSentence(text=text, evidence_ids=list(ids))], sufficiency="sufficient"
    )


GOOD_ANSWER = answer_citing(sentence_about(TARGET_FORMULA, PUBLISHED_VALUE), PUBLISHED_CLAIM)


# ----------------------------------------------------------------------------- the doubles


@dataclass(frozen=True)
class ModelCall:
    """One chat the daemon double received: ``document`` is exactly what it was sent."""

    prompt_id: str
    document: str
    output_mode: str | None


class ScriptedDaemon(DaemonClient):
    """The model daemon port. A ``DaemonClient`` in type, so the production embedding binding
    (``compose._embedder_for``) accepts it; nothing is opened and no connection is made.

    Classification goes to the offline classifier script of the orchestrate fixtures; the
    interpret call returns the typed spec; each answer call pops the next scripted answer (an
    unscripted extra call is a test failure, not a silent default); ``embed`` records the parts
    it is given and returns one fixed vector.
    """

    def __init__(self, classifier: Any, interpret: object, answers: Sequence[Answer]) -> None:
        self._classifier = classifier
        self._interpret = interpret
        self._answers = list(answers)
        self.calls: list[ModelCall] = []
        self.classified = 0
        self.embedder = QueryRecorder()
        self.embedded_parts: list[object] = []
        self.closed = False

    async def classify(self, request: RequestDerived) -> ClassifierReply:
        self.classified += 1
        reply: ClassifierReply = await self._classifier.classify(request)
        return reply

    async def chat(
        self,
        role: str,
        prompt_id: str,
        granted: StructuredInputPass | GatePass | RenderPass | DocumentPass,
        *,
        output_mode: OutputMode | None = None,
    ) -> ChatResult:
        assert isinstance(granted, GatePass)
        document = "".join(
            part.reveal() if isinstance(part, RequestDerived) else part for part in granted.payload
        )
        self.calls.append(ModelCall(prompt_id, document, output_mode))
        output: Any
        if prompt_id == INTERPRET_PROMPT:
            output = self._interpret
        else:
            assert self._answers, "the daemon double was asked for more answers than scripted"
            output = self._answers.pop(0)
        return ChatResult(
            output=output,
            role=role,
            model_tag="deepseek-v4.1-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.1.0",
            prompt_sha256="2" * 64,
            output_mode="prompted" if output_mode == "prompted" else "tool",
            requests=1,
            input_tokens=120,
            output_tokens=40,
            call_ids=(1,),
            persist_text="never",
        )

    async def embed(self, parts: Sequence[Any], *, dimension: int | None = None) -> EmbeddingResult:
        self.embedded_parts.extend(parts)
        embedded: EmbeddingResult = await self.embedder.embed(parts)
        return embedded

    async def aclose(self) -> None:
        self.closed = True

    def script(self, *answers: Answer) -> None:
        """Replace the answers the next answer calls return."""
        self._answers = list(answers)

    def calls_to(self, prompt_id: str) -> list[ModelCall]:
        return [call for call in self.calls if call.prompt_id == prompt_id]

    @property
    def touched(self) -> bool:
        """Whether the double was reached in any way."""
        return bool(self.calls or self.classified or self.embedded_parts)


class DaemonStart:
    """Stands in for ``DaemonClient.start``: counts the calls and hands out the one double."""

    def __init__(self, daemon: ScriptedDaemon) -> None:
        self.daemon = daemon
        self.calls = 0

    async def __call__(self, *args: Any, **kwargs: Any) -> ScriptedDaemon:
        self.calls += 1
        return self.daemon


def provider_document() -> dict[str, Any]:
    """One Materials Project summary record for the target material, in the shape the API has."""
    return {
        "material_id": "mp-4242",
        "formula_pretty": TARGET_FORMULA,
        "e_total": 30.5,
        "band_gap": 1.9,
        "energy_above_hull": 0.01,
        "nelements": 3,
        "nsites": 10,
        "symmetry": {"number": 221, "symbol": "Pm-3m"},
    }


class ScriptedMaterialsProject:
    """The Materials Project client: one record, and a count of the requests it was sent."""

    def __init__(self) -> None:
        self.requests = 0

    async def database_version(self) -> str:
        return "2026.09.28"

    async def summary(self, **_: Any) -> MaterialsProjectPage:
        self.requests += 1
        return MaterialsProjectPage(data=(provider_document(),), total_doc=None, api_version=None)

    async def aclose(self) -> None:
        return None


class ScriptedOptimade:
    """One OPTIMADE provider with no structure for the target."""

    def __init__(self) -> None:
        self.requests = 0

    async def structures(self, **_: Any) -> OptimadePage:
        self.requests += 1
        return OptimadePage(data=(), meta={"more_data_available": False})

    async def aclose(self) -> None:
        return None


# ------------------------------------------------------------------------------ the stores


def populate_stores(
    data_dir: Path,
    qdrant_dir: Path,
    database: Database,
    papers: Sequence[PaperSpec],
    retracted: Sequence[PaperSpec],
) -> None:
    """The papers into the graph and vector stores the command will open, with their rows.

    Every paper gets a committed publication row; ``retracted`` papers also get a retraction row.
    The stores are released before this returns: the embedded graph and the on-disk vector store
    each admit one holder, and the command opens them itself.
    """
    graph = GraphStore(prepare_data_directory(data_dir))
    client = QdrantClient(path=str(qdrant_dir))
    vectors = VectorStore(client, OxigraphNodeIndex(graph))
    vectors.preflight()
    ensure_retraction_schema(database)
    pending: list[PendingPoint] = []
    for spec in papers:
        row = staged_publication(spec)
        quads: list[Quad] = [
            *expand_graph(
                row,
                values=[extracted(spec, item) for item in spec.values],
                crops=[],
                entities=[identity(n, key) for n, key in spec.entities.items()],
                markdown_sha256=MARKDOWN,
                ontology_version="1.2",
            ).quads,
            *expand_claims(
                row,
                claims=[stated(spec, item) for item in spec.claims],
                markdown_sha256=MARKDOWN,
                ontology_version="1.2",
            ).quads,
        ]
        graph.publish_quads(publication_graph_iri(pub_id(spec.n)), quads)
        pending.extend(
            PendingPoint(point_for(spec, item), unit_vector(item.angle)) for item in spec.claims
        )
        write_publication(database, committed_publication(spec))
    vectors.upsert(pending)
    for spec in retracted:
        retract(database, spec.n)
    client.close()
    del vectors, graph
    gc.collect()


# ------------------------------------------------------------------------------- the run


@dataclass
class Run:
    """One command invocation: its exit code, the streams, and what it left on disk."""

    code: int
    stdout: str
    stderr: str
    folders: list[Path]
    reports_dir: Path

    @property
    def records(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for line in self.stdout.splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    @property
    def summary(self) -> dict[str, Any]:
        found = [
            r["fields"]
            for r in self.records
            if r.get("command") == "ask" and r["fields"].get("record") == "summary"
        ]
        assert len(found) == 1, found
        fields: dict[str, Any] = found[0]
        return fields

    @property
    def folder(self) -> Path:
        assert len(self.folders) == 1, self.folders
        return self.folders[0]

    def text_of(self, name: str) -> str:
        return (self.folder / name).read_text(encoding="utf-8")

    @property
    def result(self) -> MasterResultV3:
        """``result.json`` as a ``martes.result/3`` document: the file must declare and satisfy
        that version."""
        text = self.text_of("result.json")
        assert json.loads(text)["contract_id"] == "martes.result/3"
        parsed = parse_master_result(text)
        assert isinstance(parsed, MasterResultV3)
        return parsed

    @property
    def answer(self) -> AnswerOutcome:
        answer = self.result.answer
        assert answer is not None
        return answer


@dataclass
class Stack:
    """The configured world one test runs the command in."""

    world: Any
    capsys: pytest.CaptureFixture[str]
    daemon: ScriptedDaemon
    start: DaemonStart
    mp: ScriptedMaterialsProject
    optimade: dict[str, ScriptedOptimade]
    qdrant_dir: Path
    opened: list[str] = field(default_factory=list)
    # What each paper read returned, before the run narrowed it to the targets (the product's own
    # function is called through; only its result is kept).
    reads: list[PaperEvidenceRead] = field(default_factory=list)

    @property
    def data_dir(self) -> Path:
        path: Path = self.world.tmp / "data"
        return path

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def provider_requests(self) -> int:
        return self.mp.requests + sum(client.requests for client in self.optimade.values())

    def sources(self) -> ConfigSources:
        return ConfigSources(
            site_path=self.world.tmp / "site" / "site.toml",
            scientist_path=self.world.tmp / "home" / "scientist.toml",
            environ={
                CLASSIFIER_ENVIRON_KEY: f"http://{CONTAINER_HOST}:{self.world.listeners.port}",
                "MARTES_MP_KEY": PLACEHOLDER_MP_KEY,
            },
        )

    def configure(self, extra: str = RESEARCH_OFF) -> LoadedConfig:
        config: LoadedConfig = self.world.configured(profile="container", extra=extra)
        return config

    def ask(self, question: str = QUESTION, *flags: str, extra: str = RESEARCH_OFF) -> Run:
        """``martes ask`` on the command line, as the operator types it.

        ``folders`` of the returned run are the report folders this invocation created.
        """
        self.configure(extra)
        site = str(self.world.tmp / "site" / "site.toml")
        before = self.report_folders()
        self.capsys.readouterr()
        code = cli.run(["--site", site, "ask", *(flags or ASK_FLAGS), question], self.sources())
        streams = self.capsys.readouterr()
        folders = [path for path in self.report_folders() if path not in before]
        return Run(code, streams.out, streams.err, folders, self.reports_dir)

    def report_folders(self) -> list[Path]:
        if not self.reports_dir.exists():
            return []
        return sorted(path for path in self.reports_dir.iterdir() if path.is_dir())

    def run_rows(self) -> list[tuple[Any, ...]]:
        if not self.world.database.query("SELECT 1 FROM sqlite_master WHERE name = 'runs'"):
            return []
        rows: list[tuple[Any, ...]] = self.world.database.query(
            "SELECT run_id, status, exit_code, mode FROM runs ORDER BY run_id"
        )
        return rows


@pytest.fixture
def stack(
    tmp_path: Path,
    world: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> Iterator[Stack]:
    """The stores written, the doubles in place, and the production composition left alone."""
    qdrant_dir = tmp_path / "qdrant"
    populate_stores(world.tmp / "data", qdrant_dir, world.database, PAPERS, (RETRACTED,))

    # The one construction site of the vector client opens the on-disk store instead of dialling
    # the fixed local address.
    monkeypatch.setattr(chain, "QdrantClient", lambda **_: QdrantClient(path=str(qdrant_dir)))
    daemon = ScriptedDaemon(world.daemon, paper_spec(TARGET), (GOOD_ANSWER,) * 2)
    start = DaemonStart(daemon)
    monkeypatch.setattr(DaemonClient, "start", start)
    mp = ScriptedMaterialsProject()
    optimade: dict[str, ScriptedOptimade] = {}
    monkeypatch.setattr(compose, "MaterialsProjectClient", lambda **_: mp)
    monkeypatch.setattr(
        compose,
        "OptimadeClient",
        lambda *, provider_id, **_: optimade.setdefault(provider_id, ScriptedOptimade()),
    )
    built = Stack(world, capsys, daemon, start, mp, optimade, qdrant_dir)

    # Count how often the command opens the production services, and open them as it always does.
    real_open = compose.open_ask_services

    @asynccontextmanager
    async def counted(config: LoadedConfig, **kwargs: Any) -> Any:
        built.opened.append("opened")
        async with real_open(config, **kwargs) as services:
            assert isinstance(services, AskServices)
            yield services

    monkeypatch.setattr(ask_cli, "open_ask_services", counted)

    real_read = read_paper_evidence

    async def recorded_read(**kwargs: Any) -> PaperEvidenceRead:
        read = await real_read(**kwargs)
        built.reads.append(read)
        return read

    monkeypatch.setattr("martes.orchestrate.ask.read_paper_evidence", recorded_read)
    yield built
    gc.collect()


# ------------------------------------------------------------------------ what a run leaves


def prompt_ids(daemon: ScriptedDaemon) -> list[str]:
    """The evidence ids of the one answer prompt the daemon double received."""
    (call,) = daemon.calls_to(ANSWER_PROMPT)
    return [item["evidence_id"] for item in json.loads(call.document)["evidence"]]


def plain(markdown: str) -> str:
    """A markdown report with its backslash escapes undone, so ids and hashes can be searched."""
    return re.sub(r"\\(.)", r"\1", markdown)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def database_text(database: Database) -> str:
    """Every row of every table, as one string, for a plain substring check."""
    parts: list[str] = []
    for (name,) in database.query("SELECT name FROM sqlite_master WHERE type = 'table'"):
        parts.append(repr(database.query(f"SELECT * FROM {name}")))  # noqa: S608
    return "\n".join(parts)


def tree_text(root: Path, skip: Sequence[str] = ("graph",)) -> str:
    """The text of every file under ``root`` except the named top-level directories."""
    parts: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.relative_to(root).parts[0] not in skip:
            parts.append(path.read_bytes().decode("utf-8", "replace"))
    return "\n".join(parts)


def surfaces_of(stack: Stack, run: Run, caplog: pytest.LogCaptureFixture) -> dict[str, str]:
    """Every place a run's output or record could carry text, apart from the model prompt."""
    texts = {
        "stdout": run.stdout,
        "stderr": run.stderr,
        "log capture": caplog.text,
        "database": database_text(stack.world.database),
        "counters": repr(counters_snapshot()),
        "data directory (without the graph store)": tree_text(stack.data_dir),
    }
    for folder in run.folders:
        for path in sorted(folder.iterdir()):
            texts[f"report file {path.name}"] = path.read_text(encoding="utf-8")
    return texts


def leaked(texts: dict[str, str], needle: str) -> set[str]:
    return {name for name, text in texts.items() if needle in plain(text) or needle in text}


def snapshot_members(stack: Stack, run: Run) -> set[tuple[str, str, str]]:
    """The paper members the run's snapshot stored: (evidence id, publication id, hash)."""
    snapshot_id = run.result.evidence_snapshot_id
    rows = stack.world.database.query(
        "SELECT evidence_id, publication_id, content_hash FROM snapshot_paper_member"
        " WHERE snapshot_id = ?",
        (snapshot_id,),
    )
    return {(str(a), str(b), str(c)) for a, b, c in rows}


def snapshot_ids(stack: Stack, run: Run) -> set[str]:
    return {evidence_id for evidence_id, _, _ in snapshot_members(stack, run)}


def read_ids(stack: Stack) -> set[str]:
    """The ids the one paper read of the run returned, before the run narrowed them."""
    (read,) = stack.reads
    return {item.evidence_id for item in read.items}


def stored_claim_points(stack: Stack) -> int:
    """How many claim points the on-disk vector store holds (read once the run has closed it)."""
    client = QdrantClient(path=str(stack.qdrant_dir))
    try:
        return client.count(CLAIMS_COLLECTION).count
    finally:
        client.close()


# ------------------------------------------------------- 1: a published claim is answered


def test_a_question_about_a_published_claim_is_answered_with_three_private_files(
    stack: Stack,
) -> None:
    run = stack.ask()

    assert run.code == 0, run.stdout
    summary = run.summary
    assert (summary["status"], summary["answer_status"], summary["sufficiency"]) == (
        "complete",
        "validated",
        "sufficient",
    )
    assert stack.opened == ["opened"] and stack.start.calls == 1
    assert stack.daemon.closed

    folder = run.folder
    assert {path.name for path in folder.iterdir()} == {
        "result.json",
        "report.md",
        "report.audit.md",
    }
    assert summary["result_path"] == str(folder / "result.json")
    assert summary["report_path"] == str(folder / "report.md")
    assert summary["companion_path"] == str(folder / "report.audit.md")
    assert (summary["report_style"], summary["companion_style"]) == ("pi", "audit")
    # The folder and the folder that holds it are private; each file is owner-only.
    assert mode_of(run.reports_dir) == 0o700 and mode_of(folder) == 0o700
    assert {mode_of(path) for path in folder.iterdir()} == {0o600}

    result = run.result
    assert (result.mode, result.run_id) == ("ask", folder.name)
    cited = [i for s in run.answer.sentences for i in s.evidence_ids]
    assert cited == [PUBLISHED_CLAIM]
    published = resolve_published_set(stack.world.database)
    assert result.published_set_id == published.published_set_id
    assert published.publication_ids == frozenset({pub_id(21), pub_id(22)})
    # One hash names the result in the summary and in both reports.
    digest = master_result_hash(result)
    assert summary["master_result_hash"] == digest
    assert digest in plain(run.text_of("report.md"))
    assert digest in plain(run.text_of("report.audit.md"))
    assert stack.run_rows() == [(folder.name, "complete", 0, "ask")]


# ---------------------------------------------------- 2: provenance shown, statement never


def test_the_reports_show_the_claims_provenance_and_nothing_stores_its_statement(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    statement = PUBLISHED.statement(PUBLISHED.claims[0])

    run = stack.ask()

    assert run.code == 0
    # Where each field comes from: the fixture's own writers (page 3, the hash of the statement,
    # the span id) and the paper's DOI; the report must reproduce them, not recompute them.
    sentence_hash = sha(statement)
    span = f"spn_{1000 + 201:032x}"
    scientist = plain(run.text_of("report.md"))
    assert f"1. {PUBLISHED_CLAIM} DOI {doi_of(21)}, page 3" in scientist
    assert sentence_hash not in scientist and span not in scientist
    audit = plain(run.text_of("report.audit.md"))
    (line,) = [row for row in audit.splitlines() if row.startswith(f"1. {PUBLISHED_CLAIM}")]
    for shown in (
        f"DOI {doi_of(21)}",
        "page 3",
        f"publication {pub_id(21)}",
        f"span {span}",
        f"sentence hash {sentence_hash}",
        "retrieved via both",
    ):
        assert shown in line

    # The control: the statement did reach the model, so a scan that finds nothing is not idle.
    (answer_call,) = stack.daemon.calls_to(ANSWER_PROMPT)
    assert statement in json.loads(answer_call.document)["evidence"][0]["statement"]
    texts = surfaces_of(stack, run, caplog)
    assert leaked(texts, STATEMENT_CANARY) == set()
    assert leaked(texts, statement) == set()
    # Nor does the interpret prompt or the embedding input carry it.
    interpret = stack.daemon.calls_to(INTERPRET_PROMPT)[0].document
    assert STATEMENT_CANARY not in interpret
    assert not [t for t in stack.daemon.embedder.texts if STATEMENT_CANARY in t]
    # No store-query record is claimed anywhere (that log is not built on this path): the table
    # is empty and no output names it.
    assert stack.world.database.query("SELECT count(*) FROM store_query") == [(0,)]
    outputs = {k: v for k, v in texts.items() if k.startswith(("report file", "std"))}
    assert leaked(outputs, "store_query") == set()
    assert leaked(outputs, "ask_store_query") == set()


def test_the_leak_scan_finds_a_canary_planted_in_each_place_it_looks(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    run = stack.ask()
    assert leaked(surfaces_of(stack, run, caplog), STATEMENT_CANARY) == set()

    (stack.data_dir / "planted.txt").write_text(STATEMENT_CANARY, encoding="utf-8")
    with stack.world.database.transaction() as connection:
        connection.execute("CREATE TABLE planted (note TEXT)")
        connection.execute("INSERT INTO planted VALUES (?)", (STATEMENT_CANARY,))
    planted_stream = replace(run, stderr=f"{run.stderr}\n{STATEMENT_CANARY}")

    found = leaked(surfaces_of(stack, planted_stream, caplog), STATEMENT_CANARY)

    assert found == {"stderr", "database", "data directory (without the graph store)"}


# -------------------------------------------------- 3: a retracted claim is never offered


def test_a_retracted_publication_is_stored_but_its_claim_is_never_offered(stack: Stack) -> None:
    run = stack.ask()

    assert run.code == 0
    # The precondition: the retracted paper is committed and retracted, and its claim is stored
    # with the query vector itself (the nearest point there can be), next to the other three.
    assert stack.world.database.query(
        "SELECT state FROM publications WHERE publication_id = ?", (pub_id(23),)
    ) == [("committed",)]
    assert stack.world.database.query("SELECT publication_id FROM retraction") == [(pub_id(23),)]
    assert stored_claim_points(stack) == 4
    published = resolve_published_set(stack.world.database)
    assert pub_id(23) not in published.publication_ids

    assert RETRACTED_CLAIM not in read_ids(stack)
    assert sorted(prompt_ids(stack.daemon)) == sorted([PUBLISHED_CLAIM, PUBLISHED_VALUE_ITEM])
    (call,) = stack.daemon.calls_to(ANSWER_PROMPT)
    for absent in (RETRACTED_CLAIM, val(304), pub_id(23), str(RETRACTED_VALUE), STRANGER_CANARY):
        assert absent not in call.document
    assert not [t for t in stack.daemon.embedder.texts if STRANGER_CANARY in t]
    assert snapshot_ids(stack, run) == {PUBLISHED_CLAIM, PUBLISHED_VALUE_ITEM}


def test_citing_a_retracted_claim_anyway_is_withheld_and_still_writes_the_three_files(
    stack: Stack,
) -> None:
    # A sentence about the retracted claim's own material, property and number. The claim is not
    # in the run's evidence, so the answer is refused on the unknown id (the other codes are what
    # follows from citing nothing the run holds).
    cited = answer_citing(sentence_about(TARGET_FORMULA, RETRACTED_VALUE), RETRACTED_CLAIM)
    stack.daemon.script(cited, cited)

    run = stack.ask()

    assert run.code == 4
    summary = run.summary
    assert (summary["status"], summary["answer_status"]) == ("failed", "withheld")
    assert summary["reason_code"] == "answer_withheld" and summary["sentences"] == 0
    assert "evidence_id_foreign" in summary["failure_codes"].split(",")
    assert {path.name for path in run.folder.iterdir()} == {
        "result.json",
        "report.md",
        "report.audit.md",
    }
    assert (run.answer.status, run.answer.sentences) == ("withheld", [])
    # The withheld run carries no number of the retracted claim, in any file or stream.
    for name in ("result.json", "report.md", "report.audit.md"):
        assert str(RETRACTED_VALUE) not in run.text_of(name)
    assert str(RETRACTED_VALUE) not in run.stdout + run.stderr
    assert len(stack.daemon.calls_to(ANSWER_PROMPT)) == 2
    assert stack.run_rows() == [(run.folder.name, "failed", 4, "ask")]


# ----------------------------- 4: a committed paper about something else adds nothing


def test_a_committed_publication_about_another_material_or_property_adds_nothing(
    stack: Stack,
) -> None:
    run = stack.ask()

    assert run.code == 0
    published = resolve_published_set(stack.world.database)
    assert pub_id(22) in published.publication_ids
    # The paper read did return that paper's items (another material's band gap, the target's
    # refractive index): the narrowing to the targets is what kept them out.
    elsewhere = {OTHER_MATERIAL_CLAIM, OTHER_PROPERTY_CLAIM, val(302)}
    assert elsewhere <= read_ids(stack)
    assert not elsewhere & set(prompt_ids(stack.daemon))
    assert not elsewhere & snapshot_ids(stack, run)
    (call,) = stack.daemon.calls_to(ANSWER_PROMPT)
    for absent in (pub_id(22), STRANGER_CANARY, str(OTHER_MATERIAL_VALUE), OTHER_FORMULA):
        assert absent not in call.document
    # Not in the result's coverage grid either: the grid is the target and its property.
    coverage = json.loads(run.text_of("result.json"))["coverage"]
    assert {row["property_id"] for row in coverage["per_property_summary"]} == {"band_gap"}


# ------------------------- 5: a cited id outside the snapshot is refused, whatever the read


def test_a_cited_id_that_is_in_the_stores_but_not_in_the_run_is_withheld(stack: Stack) -> None:
    """Another paper's claim exists in the graph, the vector store and the published set."""
    sentence = sentence_about(OTHER_FORMULA, OTHER_MATERIAL_VALUE)
    stack.daemon.script(
        answer_citing(sentence, OTHER_MATERIAL_CLAIM), answer_citing(sentence, OTHER_MATERIAL_CLAIM)
    )

    run = stack.ask()

    assert run.code == 4
    assert run.summary["answer_status"] == "withheld"
    assert "evidence_id_foreign" in run.summary["failure_codes"].split(",")
    assert OTHER_MATERIAL_CLAIM not in snapshot_ids(stack, run)
    assert {path.name for path in run.folder.iterdir()} == {
        "result.json",
        "report.md",
        "report.audit.md",
    }
    assert stack.run_rows() == [(run.folder.name, "failed", 4, "ask")]


@pytest.mark.parametrize(
    "outside_id",
    [OTHER_MATERIAL_CLAIM, OTHER_PROPERTY_CLAIM, val(302)],
    ids=["another material's claim", "the target's other property", "another material's value"],
)
def test_an_id_the_read_returned_but_the_snapshot_lacks_cannot_ride_on_a_valid_citation(
    stack: Stack, outside_id: str
) -> None:
    """The sentence is true of the published claim it cites first, so every check but one passes.

    The second id is in the stores and in what the paper read returned, and is not a member of the
    run's snapshot. A validator index built from the read would hold it and accept the sentence;
    one built from the snapshot refuses it on that id alone.
    """
    cited = answer_citing(
        sentence_about(TARGET_FORMULA, PUBLISHED_VALUE), PUBLISHED_CLAIM, outside_id
    )
    stack.daemon.script(cited, cited)

    run = stack.ask()

    # The two sets genuinely differ, through the product's own paths.
    returned = read_ids(stack)
    members = snapshot_ids(stack, run)
    assert outside_id in returned and outside_id not in members
    assert returned > members and members == {PUBLISHED_CLAIM, PUBLISHED_VALUE_ITEM}
    assert run.code == 4
    assert run.summary["answer_status"] == "withheld"
    assert run.summary["failure_codes"] == "evidence_id_foreign"
    assert (run.answer.status, run.answer.sentences) == ("withheld", [])
    assert len(stack.daemon.calls_to(ANSWER_PROMPT)) == 2


# ---------------------------------------------------- 6: research on (the default) refuses


def test_with_research_enabled_the_command_refuses_before_anything_is_opened(
    stack: Stack,
) -> None:
    run = stack.ask(QUESTION, *ASK_FLAGS, extra="")

    assert run.code == 6
    (record,) = [
        r["fields"]
        for r in run.records
        if r.get("command") == "ask" and r["fields"].get("record") == "summary"
    ]
    assert record["status"] == "refused" and record["reason_code"] == "research_not_built"
    assert record["setting"] == "research.enabled" and record["layer"] == "package"
    notice = record["notice"]
    # One sentence that says what to do.
    assert len(re.split(r"(?<=[.!?])\s", notice)) == 1
    assert notice.endswith("set research.enabled = false in the site file.")
    # Nothing was opened or spent: no services, no daemon, no provider request, no run row, no
    # reports directory, and the engine lock was never taken.
    assert stack.opened == [] and stack.start.calls == 0
    assert not stack.daemon.touched
    assert stack.provider_requests == 0
    assert stack.run_rows() == []
    assert not stack.reports_dir.exists()
    assert "engine_lock_acquired" not in run.stdout


# ------------------------------------------------ 7: an unreachable vector store is typed


def test_an_unreachable_vector_store_ends_the_run_typed_before_any_call(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The real vector client, dialling an address nothing listens on.
    monkeypatch.setattr(chain, "QdrantClient", QdrantClient)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        monkeypatch.setattr(chain, "QDRANT_PORT", probe.getsockname()[1])

    run = stack.ask()

    assert run.code == 3
    (failure,) = [r["fields"] for r in run.records if r.get("command") == "ask"]
    assert failure["status"] == "failed" and failure["reason_code"] == "store_unavailable"
    assert failure["exit_code"] == 3
    assert "Traceback" not in run.stdout + run.stderr
    # The stores were opened and the check failed; nothing paid was reached.
    assert stack.opened == ["opened"]
    assert stack.start.calls == 0 and not stack.daemon.touched
    assert stack.provider_requests == 0
    assert stack.run_rows() == []
    assert not stack.reports_dir.exists()
    # The engine lock was released on the way out.
    acquire_engine_lock(prepare_data_directory(stack.data_dir), wait_seconds=0).release()


# ------------------------------------------------------------------------ 8: determinism


def test_the_same_question_over_the_same_stores_gives_the_same_evidence_and_answer(
    stack: Stack,
) -> None:
    first = stack.ask()
    second = stack.ask()

    assert (first.code, second.code) == (0, 0), second.stdout
    assert first.folder != second.folder
    one, two = first.result, second.result
    assert one.published_set_id == two.published_set_id
    assert snapshot_members(stack, first) == snapshot_members(stack, second)
    first_prompt, second_prompt = (c.document for c in stack.daemon.calls_to(ANSWER_PROMPT))
    assert first_prompt == second_prompt
    # What legitimately differs: the run id (and the master hash that covers it), the stage
    # timings (rounded to the millisecond, so two runs may or may not tie), and the snapshot id,
    # which covers the run's own provider rows -- the ids of those rows carry the run id.
    # Everything else in the result is equal.
    left = one.model_dump(mode="json")
    right = two.model_dump(mode="json")
    differing = {key for key in left if left[key] != right[key]}
    assert differing - {"timings"} == {"run_id", "evidence_snapshot_id"}
    provider_rows = stack.world.database.query("SELECT DISTINCT evidence_id FROM evidence_record")
    assert len(provider_rows) == 2
    assert master_result_hash(one) != master_result_hash(two)
    assert [row[1] for row in stack.run_rows()] == ["complete", "complete"]


# ---------------------------------------------------------------- 9: both configured styles


@pytest.mark.parametrize(
    ("style", "other", "title", "other_title"),
    [
        ("pi", "audit", "# Answer report", "# Audit view"),
        ("audit", "pi", "# Audit view", "# Answer report"),
    ],
)
def test_the_configured_style_is_the_report_and_the_other_is_the_companion(
    stack: Stack, style: str, other: str, title: str, other_title: str
) -> None:
    run = stack.ask(QUESTION, *ASK_FLAGS, "--style", style)

    assert run.code == 0
    assert {path.name for path in run.folder.iterdir()} == {
        "result.json",
        "report.md",
        f"report.{other}.md",
    }
    assert run.text_of("report.md").startswith(title)
    assert run.text_of(f"report.{other}.md").startswith(other_title)
    summary = run.summary
    assert (summary["report_style"], summary["companion_style"]) == (style, other)
    assert summary["companion_path"] == str(run.folder / f"report.{other}.md")
    result = run.result
    assert result.render_options.style == style
    digest = master_result_hash(result)
    assert digest in plain(run.text_of("report.md"))
    assert digest in plain(run.text_of(f"report.{other}.md"))


# ------------------------------------------------------- 10: the question is never embedded


def test_nothing_from_the_question_reaches_an_embedding_call(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    run = stack.ask()

    assert run.code == 0
    # The control: the question did reach the interpret prompt, so its words are live.
    interpret = stack.daemon.calls_to(INTERPRET_PROMPT)[0].document
    assert all(word in interpret for word in QUESTION_WORDS)
    # One embedding call, one part, of the one type that carries registry names and formulas.
    (part,) = stack.daemon.embedded_parts
    assert type(part) is VocabularyQuery
    (text,) = stack.daemon.embedder.texts
    # Its text is the property's registry names, sorted, then the structure database's formula for
    # the target -- listed here from the registry itself, not from the code under test.
    registry_property = package_registry().get_property("band_gap")
    assert registry_property is not None
    names = sorted({registry_property.title, *registry_property.synonyms})
    assert text == ", ".join([*names, TARGET_FORMULA])
    for word in QUESTION_WORDS:
        assert word not in text
    # Nor does the question reach the answer prompt or any record.
    (answer_call,) = stack.daemon.calls_to(ANSWER_PROMPT)
    assert not [word for word in QUESTION_WORDS if word in answer_call.document]
    assert leaked(surfaces_of(stack, run, caplog), QUESTION_NONCE) == set()
