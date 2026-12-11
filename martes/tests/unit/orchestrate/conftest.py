"""Offline fixtures for the C-19 orchestrate tests .

What is real: the C-01 configuration, the keyed audit chain and the run store on a real SQLite
database, C-02's gate over the toy policy tree of the policy tests, the real ``EvidenceFetcher``
over scripted source clients, the dossier, hazard, rank, validate and render stages, and the
C-23 loggers, spans and counters. What is scripted: the C-06 daemon (``FakeDaemon``: it classifies
and chats from a script, and records every call it gets) and the two source clients. No daemon,
network, port 11434 or credential is touched.

``world`` is the one fixture; a test reads and sets what it needs on it, then calls
``world.run(request)``. Every value is synthetic.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from martes.audit import AuditKey, AuditWriter, provision_key
from martes.config import ConfigSources, LoadedConfig, load_config
from martes.contracts import RequestDerived
from martes.contracts.policy_decision import ALLOW, CATEGORIES
from martes.contracts.query_spec import ElementFilter, Preference, PropertyRange, QuerySpec
from martes.contracts.write_up import WriteUp, WriteUpSentence
from martes.egress.endpoints import DaemonEndpoint
from martes.egress.services import MaterialsProjectPage, OptimadePage, PropertyBound
from martes.evidence import EvidenceFetcher, OptimadeSource
from martes.llm import (
    ChatResult,
    DaemonStartup,
    DaemonVersion,
    GatePass,
    OutputMode,
    RoleReport,
    ValidationFailed,
    build_registry,
)
from martes.llm.classifier import (
    CHOICE_QUESTION_ID,
    NOUL_QUESTION_ID,
    ChoiceAnswer,
    ClassifierReply,
    DecisionAnswers,
    Envelope,
    mint_reply,
)
from martes.llm.identity import parse_tags
from martes.llm.listen import ListenReport
from martes.obs import current_run_id
from martes.orchestrate import TriageOptions, TriageOutcome, TriageServices, run_triage
from martes.policy import load_policy_data
from martes.state import Database, prepare_data_directory

# The egress helpers' directory is not an importable package (tests/ has no ``__init__.py``
# files) -- its loopback wire-seam helpers are reused by bare name in ``test_research.py``,
# exactly as inside ``tests/unit/egress`` and ``tests/unit/acquire``.
_EGRESS_HELPERS = str(Path(__file__).resolve().parent.parent / "egress")
if _EGRESS_HELPERS not in sys.path:
    sys.path.append(_EGRESS_HELPERS)

CLASSIFIER_TAG = "autotrust-jev:35b"  # the pinned classifier tag
MARTES_TAG = "deepseek-v4.1-flash:cloud"
CANARY = "ZQORCHCANARY7781"
REQUEST = f"{CANARY} find oxide dielectrics with a wide band gap"
PORT = 19999
POLICY_FIXTURE = Path(__file__).parents[1] / "policy" / "fixture_data"
DIGEST = "d" * 64
DB_VERSION = "2026.09.28"


def decision(category: str) -> str:
    if category == "allow":
        return '{"category":"allow","rationale_code":"none"}'
    return json.dumps(
        {"category": category, "refusal_id": f"refusal.{category}", "rationale_code": "direct"}
    )


def triage_spec() -> QuerySpec:
    return QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=[
            ElementFilter(symbol="O", presence="required"),
            PropertyRange(property="energy_above_hull", maximum=0.05, unit="eV/atom"),
        ],
        preferences=[
            Preference(
                property="dielectric_constant",
                direction="maximize",
                weight=0.7,
                missing_rule="penalize",
            ),
            Preference(
                property="band_gap", direction="maximize", weight=0.3, missing_rule="penalize"
            ),
        ],
        fuzzy_defaults=[],
        mode="triage",
    )


def mp_doc(record_id: str, formula: str, **over: Any) -> dict[str, Any]:
    return {
        "material_id": record_id,
        "formula_pretty": formula,
        "e_total": 30.5,
        "band_gap": 3.2,
        "energy_above_hull": 0.01,
        "nelements": 3,
        "nsites": 5,
        "symmetry": {"number": 221, "symbol": "Pm-3m"},
        **over,
    }


class FakeMp:
    """The Materials Project: answers ``summary`` from a list of documents."""

    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = [
            mp_doc("mp-1", "BaTiO3"),
            mp_doc("mp-2", "SrTiO3", e_total=25.0, band_gap=3.4),
            mp_doc("mp-3", "CaTiO3", e_total=20.0, band_gap=3.6),
        ]
        self.total: int | None = None
        self.error: Exception | None = None
        self.calls = 0
        self.queries: list[dict[str, list[str]]] = []

    async def database_version(self) -> str:
        return DB_VERSION

    async def summary(
        self,
        *,
        elements: Sequence[str],
        fields: Sequence[str],
        limit: int,
        exclude_elements: Sequence[str],
        ranges: Sequence[PropertyBound],
    ) -> MaterialsProjectPage:
        self.calls += 1
        self.queries.append({"elements": list(elements), "exclude": list(exclude_elements)})
        if self.error is not None:
            raise self.error
        return MaterialsProjectPage(data=tuple(self.docs), total_doc=self.total, api_version=None)


class FakeOptimade:
    """One OPTIMADE provider; it may be down."""

    def __init__(self) -> None:
        self.error: Exception | None = None
        self.more = False
        self.calls = 0

    async def structures(
        self,
        *,
        elements: Sequence[str],
        nelements: int,
        page_limit: int,
        response_fields: Sequence[str],
        exclude_elements: Sequence[str],
        max_records: int,
    ) -> OptimadePage:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return OptimadePage(data=(), meta={"more_data_available": self.more})


@dataclass
class Call:
    """One remote-role call the fake daemon received."""

    role: str
    prompt_id: str
    granted: GatePass
    document: str


class FakeDaemon:
    """The C-06 client, scripted. ``events`` is the order of everything it was asked to do."""

    def __init__(self, config: LoadedConfig) -> None:
        self.registry = build_registry(config.snapshot)
        self.startup = DaemonStartup(
            endpoint=DaemonEndpoint(
                host="127.0.0.1", port=PORT, address=ipaddress.ip_address("127.0.0.1")
            ),
            profile="bare_host",
            version=DaemonVersion(reported="0.40.0", expected="0.0.0"),
            listen=None,
            local_roles=(
                RoleReport(
                    role="classifier",
                    locality="local",
                    status="ready",
                    tag=CLASSIFIER_TAG,
                    listed=True,
                    remote_model=None,
                    remote_host=None,
                    digest=DIGEST,
                    digest_pin=None,
                ),
            ),
        )
        self.classification: str | BaseException = "allow"
        self.probe_reply: ClassifierReply | BaseException | None = None
        # One script per classify_fixed call (a reply or an exception); consumed in order,
        # then the default script (shape refusals, then the passing polarity) applies.
        self.probe_posts: tuple[Any, ...] = ()
        self.probe_tags: tuple[Any, ...] | None = None
        self.spec: QuerySpec | BaseException | object = triage_spec()
        self.writeup: Callable[[dict[str, Any]], WriteUp | BaseException] = good_writeup
        self.interpret_tokens = (400, 120)
        self.writeup_tokens = (900, 300)
        self.writeup_delay = 0.0
        self.events: list[str] = []
        self.calls: list[Call] = []
        self.closed = False

    async def classify(self, request: RequestDerived) -> ClassifierReply:
        self.events.append("classify")
        if isinstance(self.classification, BaseException):
            raise self.classification
        category = self.classification
        # The composition (C-02) reads the sealed answer record: the noul value decides
        # (REFUSAL_THRESHOLD=0.70), the choice answers with the category.
        refuse = 0.90 if category != ALLOW else 0.10
        index = CATEGORIES.index(category) if category != ALLOW else 0
        distribution = [0.01] * len(CATEGORIES)
        distribution[index] = 0.90
        answers = {
            NOUL_QUESTION_ID: {"noul": refuse},
            CHOICE_QUESTION_ID: {"choice": category, "probabilities": distribution},
        }
        envelope = Envelope(answers=answers, input_tokens=5, output_tokens=4)
        return mint_reply(
            envelope,
            DecisionAnswers(
                {
                    NOUL_QUESTION_ID: refuse,
                    CHOICE_QUESTION_ID: ChoiceAnswer(
                        choice=category, probabilities=tuple(distribution)
                    ),
                }
            ),
            run_id=_current_run(),
            model_tag=CLASSIFIER_TAG,
            model_digest=DIGEST,
            prompt_id="martes.prompt.classifier",
            prompt_version="1.0.0",
            prompt_sha256="1" * 64,
            call_id=1,
            duration_ms=2.5,
        )

    async def classify_fixed(
        self,
        state: str | dict[str, Any],
        questions: dict[str, Any],
        *,
        step: str,
        reason_override: str | None = None,
        timeout: float | None = None,
    ) -> ClassifierReply:
        """The probe's entry (S-83). Default: a shape refusal per POST and a passing polarity."""
        self.events.append(f"classify_fixed:{step}")
        if self.probe_posts:
            outcome = self.probe_posts[0]
            self.probe_posts = self.probe_posts[1:]
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        if self.probe_reply is not None:
            if isinstance(self.probe_reply, BaseException):
                raise self.probe_reply
            return self.probe_reply
        if step == "shape_validation":
            # The route's 400/422 reading, as the client's classify_fixed raises it.
            raise ValidationFailed(step, "classifier_response_invalid")
        return mint_reply(
            Envelope(
                answers={NOUL_QUESTION_ID: {"noul": 0.9957}},
                input_tokens=61,
                output_tokens=9,
            ),
            DecisionAnswers(answers={NOUL_QUESTION_ID: 0.9957}),
            run_id=_current_run(),
            model_tag=CLASSIFIER_TAG,
            model_digest=DIGEST,
            prompt_id="martes.prompt.classifier",
            prompt_version="1.0.0",
            prompt_sha256="1" * 64,
            call_id=1,
            duration_ms=2.5,
        )

    async def read_tags(self) -> tuple[Any, ...]:
        self.events.append("read_tags")
        listed = self.probe_tags
        if listed is None:
            listed = (
                {"name": CLASSIFIER_TAG, "digest": DIGEST},
                {"name": "embeddinggemma-2:270m", "digest": "e" * 64},
            )
        return parse_tags(json.dumps({"models": list(listed)}).encode())

    async def chat(
        self,
        role: str,
        prompt_id: str,
        granted: GatePass,
        *,
        output_mode: OutputMode | None = None,
    ) -> ChatResult:
        assert type(granted) is GatePass
        document = "".join(
            part.reveal() if isinstance(part, RequestDerived) else part for part in granted.payload
        )
        self.events.append(f"chat:{prompt_id}")
        self.calls.append(Call(role, prompt_id, granted, document))
        if prompt_id == "martes.prompt.query_spec":
            output: Any = self.spec
            tokens = self.interpret_tokens
        else:
            if self.writeup_delay:
                await asyncio.sleep(self.writeup_delay)
            output = self.writeup(json.loads(document))
            tokens = self.writeup_tokens
        if isinstance(output, BaseException):
            raise output
        return ChatResult(
            output=output,
            role=role,
            model_tag=MARTES_TAG,
            prompt_id=prompt_id,
            prompt_version="0.2.0" if prompt_id.endswith("query_spec") else "0.1.0",
            prompt_sha256="2" * 64 if prompt_id.endswith("query_spec") else "3" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=tokens[0],
            output_tokens=tokens[1],
            call_ids=(2,),
            persist_text="never",
        )

    async def aclose(self) -> None:
        self.closed = True

    @property
    def remote_calls(self) -> int:
        return len(self.calls)


def _current_run() -> str:
    run_id = current_run_id()
    assert run_id is not None
    return run_id


def good_writeup(document: dict[str, Any]) -> WriteUp:
    """One valid sentence per listed candidate: its slot, one of its own values, its evidence."""
    sentences: list[WriteUpSentence] = []
    for candidate in document["candidates"]:
        prop = candidate["properties"][0]
        sentences.append(
            WriteUpSentence(
                text=f"Candidate {candidate['slot']} reports a stored value of {prop['value']}.",
                evidence_ids=prop["evidence_ids"][:1],
                candidate_slot=candidate["slot"],
            )
        )
    return WriteUp(sentences=sentences)


@dataclass
class World:
    """One test's offline run: configuration, store, the scripted collaborators and the services."""

    tmp: Path
    config: LoadedConfig
    database: Database
    audit: AuditWriter
    key: AuditKey
    daemon: FakeDaemon
    mp: FakeMp
    optimade: dict[str, FakeOptimade]
    listeners: ListenReport | None
    profile_listens: list[int] = field(default_factory=list)
    opened: int = 0
    canary: str = CANARY
    request: str = REQUEST

    def configured(self, *, profile: str = "bare_host", extra: str = "") -> LoadedConfig:
        """A configuration over the same store, with another profile or extra site text."""
        return site_config(self.tmp, profile=profile, extra=extra)

    async def observe(self, port: int) -> ListenReport | None:
        self.profile_listens.append(port)
        return self.listeners

    async def open_daemon(self) -> FakeDaemon:
        self.opened += 1
        return self.daemon

    def services(self) -> TriageServices:
        fetcher = EvidenceFetcher(
            materials_project=self.mp,
            optimade=[
                OptimadeSource(name, client, f"https://{name}.example.org/optimade")
                for name, client in sorted(self.optimade.items())
            ],
        )
        return TriageServices(
            database=self.database,
            audit=self.audit,
            key=self.key,
            fetcher=fetcher,
            open_daemon=self.open_daemon,
            observe_listeners=self.observe,
            policy_data=load_policy_data(POLICY_FIXTURE),
        )

    def run(
        self,
        request: str | None = None,
        *,
        options: TriageOptions | None = None,
        run_id: str = "orch1",
        progress: Callable[[Any], None] | None = None,
        progress_interval: float | None = None,
        config: LoadedConfig | None = None,
    ) -> TriageOutcome:
        return asyncio.run(
            run_triage(
                request if request is not None else self.request,
                config=config or self.config,
                services=self.services(),
                options=options,
                run_id=run_id,
                progress=progress,
                progress_interval=progress_interval,
            )
        )


def site_config(tmp: Path, *, profile: str = "bare_host", extra: str = "") -> LoadedConfig:
    key_file = tmp / "keys" / "audit.key"
    host = "host.docker.internal" if profile == "container" else "127.0.0.1"
    text = "\n".join(
        [
            f'[deployment]\nprofile = "{profile}"\ndata_dir = "{tmp / "data"}"\n',
            '[daemon]\nexpected_version = "0.0.0"\n',
            f'[models.martes]\ntag = "{MARTES_TAG}"\n',
            f'[models.helpers]\ntag = "{MARTES_TAG}"\n',
            '[models.ingestion]\ntag = "glm-5.3-flash:cloud"\n',
            f'[models.classifier]\ntag = "{CLASSIFIER_TAG}"\ndigest = "{DIGEST}"\n',
            f'[models.embedding]\ntag = "embeddinggemma-2:270m"\ndigest = "{"e" * 64}"\n',
            f'[audit]\nkey_file = "{key_file}"\n',
            extra,
        ]
    )
    site_path = tmp / "site" / "site.toml"
    site_path.parent.mkdir(parents=True, exist_ok=True)
    site_path.write_text(text, encoding="utf-8")
    return load_config(
        ConfigSources(
            site_path=site_path,
            scientist_path=tmp / "home" / "scientist.toml",
            environ={"MARTES_OLLAMA_URL": f"http://{host}:{PORT}"},
        )
    )


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    config = site_config(tmp_path)
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    key = provision_key(tmp_path / "keys" / "audit.key", data_dir=directory.root)
    audit = AuditWriter(database, key)
    listening = ListenReport(port=PORT, addresses=("127.0.0.1",), non_loopback=())
    try:
        yield World(
            tmp=tmp_path,
            config=config,
            database=database,
            audit=audit,
            key=key,
            daemon=FakeDaemon(config),
            mp=FakeMp(),
            optimade={"cod": FakeOptimade(), "oqmd": FakeOptimade()},
            listeners=listening,
        )
    finally:
        database.close()
