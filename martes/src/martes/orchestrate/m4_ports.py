"""The M4 lane ports: Protocols only, so unit tests inject doubles and product code binds reals.

PD1 (A-TD) makes ``m4_ports.py`` the seam: the ``ask`` lane, the eval judge and every M4 lane
unit test type their collaborators against these Protocols, and the production bindings (which
satisfy them structurally) are supplied at wiring time. Nothing here implements a port, imports
``tests/``, or branches on a testing flag.

``Meter`` is the one protocol every paid call site shares: check before a
billable call (``check`` for a model call, ``check_request`` for a search dispatch), then exactly
one add after it (``add``, ``record`` where a ``stage_spend`` row is written, or
``add_request``). ``SpendMeter`` satisfies it with no signature change; the seam subset is nine
members, and ``stage_totals`` is deliberately excluded because it is a reporting read, not a
call-site seam.

The remaining ports mirror the shipped collaborators' signatures exactly, so
``TriageDaemon``, ``Fetcher``, ``Acquisition``, the real splitter and ``match_number`` all
satisfy them structurally. ``Splitter`` and ``NumberMatcher`` are the validator doubles BLG's
judge takes (``des:455``: "the same imported functions, versions recorded with each verdict").
"""

from __future__ import annotations

from collections.abc import Sequence
from decimal import Decimal
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from martes.contracts.stage import StageName
from martes.orchestrate.spend import CallKind, SpendEntry

if TYPE_CHECKING:
    from martes.contracts.query_spec import QuerySpec
    from martes.contracts.request_derived import RequestDerived
    from martes.contracts.result_v2 import AcquisitionRow
    from martes.evidence import FetchOutcome
    from martes.llm.classifier import ClassifierReply
    from martes.llm.client import ChatResult
    from martes.llm.gate import GatePass
    from martes.llm.model import OutputMode
    from martes.state.database import Database

__all__ = [
    "Acquisition",
    "AskDaemon",
    "Chat",
    "Classifier",
    "Fetcher",
    "Meter",
    "NumberMatcher",
    "Splitter",
]


@runtime_checkable
class Meter(Protocol):
    """One run's spend meter: the check-before / add-after seam every paid call site shares."""

    @property
    def used(self) -> float: ...

    @property
    def cap(self) -> float: ...

    @property
    def reached(self) -> bool: ...

    @property
    def entries(self) -> tuple[SpendEntry, ...]: ...

    def check(self, *, stage: StageName | None = None) -> None: ...

    def add(
        self, tag: str, input_tokens: int, output_tokens: int, *, billable: bool = True
    ) -> float: ...

    def record(
        self,
        tag: str,
        input_tokens: int,
        output_tokens: int,
        *,
        stage: StageName,
        call_kind: CallKind,
        model_tag: str | None = None,
    ) -> SpendEntry: ...

    def check_request(self) -> None: ...

    def add_request(self) -> float: ...


class Classifier(Protocol):
    """The layer-1 gate and classifier seam (``TriageDaemon.classify`` satisfies it)."""

    async def classify(self, request: RequestDerived) -> ClassifierReply: ...


class Chat(Protocol):
    """One checked, ledgered model call (``TriageDaemon.chat`` satisfies it)."""

    async def chat(
        self,
        role: str,
        prompt_id: str,
        granted: GatePass,
        *,
        output_mode: OutputMode | None = None,
    ) -> ChatResult: ...


class AskDaemon(Classifier, Chat, Protocol):
    """What the ``ask`` lane needs of C-06: classify, chat, and close."""

    async def aclose(self) -> None: ...


class Fetcher(Protocol):
    """The database fetch seam (``martes.evidence.EvidenceFetcher`` satisfies it)."""

    async def fetch(
        self,
        spec: QuerySpec,
        *,
        run_id: str,
        database: Database,
        preset_required_elements: Sequence[str] = (),
        clock: float | None = None,
    ) -> FetchOutcome: ...


class Acquisition(Protocol):
    """The acquisition seam (``AcquisitionEngine`` satisfies it)."""

    async def acquire(
        self, doi: str, *, run_id: str, clock: float | None = None
    ) -> AcquisitionRow: ...


class Splitter(Protocol):
    """The C-17 sentence splitter seam (``martes.splitter/1``); one sentence in, its parts out."""

    def split(self, text: str) -> tuple[str, ...]: ...


class NumberMatcher(Protocol):
    """The C-17 number matcher seam; ``validate.numbers.match_number`` satisfies it as-is."""

    def __call__(self, stated: Decimal, value: float) -> bool: ...
