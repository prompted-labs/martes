"""The C-03 tool registry: every LLM-callable tool, per M1-M3 role (design T-3 C-03; K-01, K-11).

An agent receives tools only from here. The M1 roles hold their **output tool only**, and M3's
four ingestion roles are output-only in the same way; M2 adds the one helper role:

The classifier calls the decision route directly and carries no tool at all:
===================  ==================  ================  ====================================
role                 model role (C-06)    output contract   how the reply reaches the contract
===================  ==================  ================  ====================================
classifier           classifier           PolicyDecision    the ``decision_route`` answers on
                                                             ``/v1/systemone`` -- no tool, no
                                                             ``format`` schema (G1 amendment 6
                                                             section 2.2; S-39)
interpret            martes               QuerySpec         the output tool, over
                                                             ``/v1/chat/completions``
write_up             martes               WriteUp           the output tool, over
                                                             ``/v1/chat/completions``
transcribe           ingestion            Transcription     the output tool, over
                                                             ``/v1/chat/completions``
extract              ingestion            Extraction        the output tool, over
                                                             ``/v1/chat/completions``
claimify_select      ingestion            ClaimSelectionReply  the output tool, over
                                                             ``/v1/chat/completions``
claimify_decompose   ingestion            ClaimSet          the output tool, over
                                                             ``/v1/chat/completions``
===================  ==================  ================  ====================================

At M1 there is no function tool, no provider-executed built-in tool (S-10), and no file, wetlab,
lab-system or private-network tool. M2 (plan S-94, N10; delta note 2) adds the one helper role and
its three function tools — ``web_search``/``fetch_page`` (``web`` zone) and ``scholarly_search``
(``service`` zone) — as **new registry entries with a reviewed allowlist edit**, which S-99s
reviews: a zone-touching tool is a new registry entry, a reviewed allowlist edit and a
security-owned change, not an adjustment of an existing one. M3 (S10b; amendment 3 section 2.6;
round 2 section D.4) adds the four ingestion roles — ``transcribe``, ``extract``,
``claimify_select`` and ``claimify_decompose`` — as **output-only** entries: each holds its one
output tool, zone ``none``, so no zone is touched and the additive allowlist edit is the ordinary
review, not the security-reviewed zone-touching change the M2 helper tools required.
``claimify_disambiguate`` is a **prompt id**, not a role (amendment 3 section 3.2, F-14). A
function tool is martes-executed and read-only on martes's own state (its ``side_effect`` stays
``none``); its zone is the only reach a spec carries. No provider-executed built-in tool can
still be expressed: ``TOOL_KINDS`` is exactly ``{"output", "function"}``, and the M1 and M3 roles
still hold their one output tool each, zone ``none``.

The registry is compared to a reviewed allowlist file by the registry-equality test (K-01). That
test is mechanical but bounded: it catches a tool added, removed or altered without the allowlist
being edited, and it passes a tool added together with a matching allowlist edit. The review of
that edit is the control.

Fail closed: building a registry from an invalid entry raises ``ToolRefused``; asking for a role
or tool the registry does not hold raises ``ToolRefused``. Every message is fixed text; a refusal
never carries a name it was given, which may have come from a model reply.

**The eval-run guard** (``refuse_eval_run_tools``; Brave ruling §3.3; amendment 2 §6): at M2 no
eval run calls the live search provider, and no Search Result is used to create, evaluate or
benchmark a model. The registry refuses ``web_search`` and ``fetch_page`` outright for an eval
run: the run's kind is declared in the registry's scope (``eval_run_scope``), a helper run
binding tools under an eval run is refused by the binding itself, and the refusal is asserted by
the guard's own test. ``scholarly_search`` is refused with them: an eval run at M2 runs no
research stage at all, and a scholarly call is one outbound helper call like any other. The
runner-side half of the check (the eval runner's sources never name the tools) is the eval
exclusion check's, not this module's.
"""

from __future__ import annotations

import contextlib
import contextvars
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Literal, get_args

from martes.config import ROLES
from martes.contracts import CONTRACTS, RECORD_CONTRACTS, ContractModel

__all__ = [
    "ALLOWLIST_SCHEMA",
    "CHANNELS",
    "EVAL_REFUSED_TOOLS",
    "HELPER_TOOL_NAMES",
    "M1_ROLES",
    "M2_ROLES",
    "M3_ROLES",
    "OUTPUT_TOOL_NAME",
    "REGISTRY",
    "SIDE_EFFECTS",
    "TOOL_KINDS",
    "TOOL_ZONES",
    "ToolRefused",
    "ToolRegistry",
    "ToolSpec",
    "build_registry",
    "eval_run",
    "eval_run_scope",
    "refuse_eval_run_tools",
]

ALLOWLIST_SCHEMA: Final = "martes.tools.allowlist/1"
# pydantic-ai's name for the output tool of a ``ToolOutput`` (the daemon request body names it).
OUTPUT_TOOL_NAME: Final = "final_result"

ToolKind = Literal["output", "function"]
Channel = Literal["output_tool", "decision_route", "function_call"]
# The egress zones and the closed ``none``: the zone names are the shipped ``ZoneName`` set
# (martes.egress.rules), in its order, and the agreement test pins the tuple. ``web`` and
# ``acquire`` are the M2 open zones (S-91); only a reviewed allowlist edit admits a tool that
# touches one (the registry's own rule above).
ToolZone = Literal["none", "service", "daemon", "internal", "web", "acquire"]
SideEffect = Literal["none"]
TOOL_KINDS: Final[tuple[str, ...]] = get_args(ToolKind)
CHANNELS: Final[tuple[str, ...]] = get_args(Channel)
TOOL_ZONES: Final[tuple[str, ...]] = get_args(ToolZone)
SIDE_EFFECTS: Final[tuple[str, ...]] = get_args(SideEffect)

M1_ROLES: Final = ("classifier", "interpret", "write_up")
# M2 adds the helper role (C-08): the model_role is the C-06 ``helpers`` remote role, and the
# entry holds the three helper function tools, per the reviewed allowlist edit (N10; delta
# note 2; S-99s still reviews it).
M2_ROLES: Final = (*M1_ROLES, "helpers")
# M3 adds the four ingestion roles (S10b; amendment 3 section 2.6; round 2 section D.4). Each
# holds its one output tool and no function tool, so no zone is touched. ``claimify_disambiguate``
# is a prompt id, not a role (amendment 3 section 3.2, F-14).
M3_ROLES: Final = (*M2_ROLES, "transcribe", "extract", "claimify_select", "claimify_decompose")
HELPER_TOOL_NAMES: Final = ("web_search", "fetch_page", "scholarly_search")
# The search tools an eval run may never bind (Brave ruling §3.3): at M2 no eval run calls the
# live search provider. ``web_search`` and ``fetch_page`` reach the provider; a research run's
# ``scholarly_search`` is an outbound helper call of the same research stage, and an eval run
# binds none of them. An **alias** of the helper name set, never a second literal: a fourth
# helper tool must not be able to reach the role while the eval guard keeps the old three
# (S-99u; S-99p F2).
EVAL_REFUSED_TOOLS: Final = HELPER_TOOL_NAMES
_eval_run: Final[contextvars.ContextVar[bool]] = contextvars.ContextVar(
    "martes_eval_run", default=False
)
_NAME: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_NAME_LIMIT: Final = 64


class ToolRefused(Exception):  # noqa: N818 -- a refusal signal, like ContractInvalid
    """A registry entry, role or tool the registry does not accept. Fixed text, a reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("a tool registry request was refused")
        self.reason_code = reason_code


def _good_name(value: object) -> bool:
    return isinstance(value, str) and len(value) <= _NAME_LIMIT and bool(_NAME.fullmatch(value))


@dataclass(frozen=True)
class ToolSpec:
    """One LLM-callable tool: what it is, what it returns, and what it can reach.

    ``channel`` is how the reply reaches the contract: ``output_tool`` is a tool definition sent
    to the model; ``decision_route`` is the classifier's own validated answers on ``/v1/systemone``
    (S-39: no tool, no ``format`` schema -- the decision route returns the answers and C-06
    validates them, G1a6 section 2.2); ``function_call`` is a tool the model calls and martes
    executes, whose ``contract_id`` -- where one exists -- is the contract its **arguments** are
    validated against in code (the M2 helper queries carry ``martes.helper_query/1``). A function
    tool may hold ``None``: its admitted input set is code-owned, not a contract (``fetch_page``
    is admitted only on a URL the search provider returned in the same run). ``contract_id`` is
    ``None`` for a ``function`` tool only; an output tool always names one of ``CONTRACTS``.

    ``side_effect`` stays ``none`` for the shipped set: the helper tools are reads (HTTP GETs
    that write nothing anywhere), so the zone is the only reach a spec carries.
    """

    name: str
    kind: str
    contract_id: str | None
    channel: str
    zone: str
    side_effect: str

    def __post_init__(self) -> None:
        if not _good_name(self.name):
            raise ToolRefused("tool_name_invalid")
        if self.kind not in TOOL_KINDS:
            raise ToolRefused("tool_kind_unknown")
        if self.contract_id is None:
            if self.kind != "function":
                raise ToolRefused("tool_contract_unknown")
        elif self.kind == "output" and self.contract_id not in CONTRACTS:
            raise ToolRefused("tool_contract_unknown")
        elif self.kind == "function" and self.contract_id not in {
            **CONTRACTS,
            **RECORD_CONTRACTS,
        }:
            raise ToolRefused("tool_contract_unknown")
        if self.channel not in CHANNELS:
            raise ToolRefused("tool_channel_unknown")
        if self.zone not in TOOL_ZONES:
            raise ToolRefused("tool_zone_unknown")
        if self.side_effect not in SIDE_EFFECTS:
            raise ToolRefused("tool_side_effect_unknown")

    @property
    def contract(self) -> type[ContractModel]:
        if self.contract_id is None:  # a spec without a contract id has no model to return
            raise ToolRefused("tool_contract_unknown")
        known = {**CONTRACTS, **RECORD_CONTRACTS}
        try:
            return known[self.contract_id]
        except KeyError:
            raise ToolRefused("tool_contract_unknown") from None

    def as_record(self) -> dict[str, str | None]:
        """The spec as the allowlist file records it (every field, no derived value)."""
        return {
            "name": self.name,
            "kind": self.kind,
            "channel": self.channel,
            "contract_id": self.contract_id,
            "zone": self.zone,
            "side_effect": self.side_effect,
        }


@dataclass(frozen=True)
class _RoleEntry:
    model_role: str
    tools: tuple[ToolSpec, ...]


class ToolRegistry:
    """Role -> the exhaustive tuple of tools that role's agent may be given. Immutable."""

    __slots__ = ("_entries",)

    _entries: Mapping[str, _RoleEntry]

    def __init__(self, entries: Mapping[str, _RoleEntry]) -> None:
        object.__setattr__(self, "_entries", MappingProxyType(dict(entries)))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("the tool registry is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("the tool registry is immutable")

    @property
    def roles(self) -> tuple[str, ...]:
        return tuple(self._entries)

    def model_role(self, role: str) -> str:
        """The C-06 model role this agent role calls."""
        return self._entry(role).model_role

    def tools(self, role: str) -> tuple[ToolSpec, ...]:
        """Every tool registered for ``role``. ``ToolRefused("role_unknown")`` for any other."""
        return self._entry(role).tools

    def output_contract(self, role: str) -> type[ContractModel]:
        """The contract ``role``'s output tool returns (its one output tool)."""
        outputs = [t for t in self.tools(role) if t.kind == "output"]
        if len(outputs) != 1:
            raise ToolRefused("output_tool_not_unique")
        return outputs[0].contract

    def verify_agent_tools(self, role: str, names: Iterable[str]) -> None:
        """Refuse unless ``names`` is exactly the tool set registered for ``role``.

        An agent is built from this check's argument, so a tool the registry does not hold, a
        registered tool left out and a duplicate each stop the build (design "Fails closed":
        an unknown tool is refused).
        """
        given = list(names)
        registered = [t.name for t in self.tools(role)]
        if sorted(given) != sorted(registered):
            raise ToolRefused("tool_set_mismatch")

    def snapshot(self) -> dict[str, Any]:
        """The registry as the allowlist file records it, for the equality test (K-01)."""
        return {
            "schema": ALLOWLIST_SCHEMA,
            "roles": {
                role: {
                    "model_role": entry.model_role,
                    "tools": [t.as_record() for t in entry.tools],
                }
                for role, entry in sorted(self._entries.items())
            },
        }

    def _entry(self, role: str) -> _RoleEntry:
        entry = self._entries.get(role) if isinstance(role, str) else None
        if entry is None:
            raise ToolRefused("role_unknown")
        return entry


def build_registry(entries: Mapping[str, tuple[str, Iterable[ToolSpec]]]) -> ToolRegistry:
    """A registry from ``{role: (model_role, tools)}``, refusing anything malformed.

    Checks: every M1/M2/M3 role is present and no other role is (``M3_ROLES`` = the M1 trio, the
    C-08 helper role and the four M3 ingestion roles); a role's model role is a known C-06 role
    (the classifier role calls the ``classifier`` model role and no other role does); a role's
    tool names are unique. ``ToolSpec`` already refused an unknown kind, contract, channel, zone
    or side effect.
    """
    if set(entries) != set(M3_ROLES):
        raise ToolRefused("roles_mismatch")
    built: dict[str, _RoleEntry] = {}
    for role, (model_role, tools) in entries.items():
        specs = tuple(tools)
        if model_role not in ROLES or (role == "classifier") != (model_role == "classifier"):
            raise ToolRefused("model_role_invalid")
        if len({t.name for t in specs}) != len(specs):
            raise ToolRefused("tool_name_duplicate")
        built[role] = _RoleEntry(model_role, specs)
    return ToolRegistry({role: built[role] for role in M3_ROLES})


def _output(contract_id: str, channel: Channel) -> ToolSpec:
    return ToolSpec(OUTPUT_TOOL_NAME, "output", contract_id, channel, "none", "none")


def _function(name: str, contract_id: str | None, zone: ToolZone) -> ToolSpec:
    """One helper function tool: martes executes it, and its zone is its only reach."""
    return ToolSpec(name, "function", contract_id, "function_call", zone, "none")


def eval_run() -> bool:
    """Whether the current scope declares an eval run (``eval_run_scope``); ``False`` outside."""
    return _eval_run.get() is True


@contextlib.contextmanager
def eval_run_scope() -> Iterator[None]:
    """Declare the current scope an eval run: helper tool binding inside it is refused."""
    token = _eval_run.set(True)
    try:
        yield
    finally:
        _eval_run.reset(token)


def refuse_eval_run_tools(names: Iterable[str]) -> None:
    """Refuse the helper tools in an eval run, before any binding (Brave ruling §3.3).

    Called by the tool-binding side for the exactly the names it intends to bind. In an eval
    run (``eval_run()``) every helper tool is refused with ``eval_run_tool_refused``; outside
    an eval run the call is inert. The refusal never carries the name it was given.
    """
    if not eval_run():
        return
    for name in names:
        if isinstance(name, str) and name in EVAL_REFUSED_TOOLS:
            raise ToolRefused("eval_run_tool_refused")


REGISTRY: Final[ToolRegistry] = build_registry(
    {
        # The four M3 ingestion roles (S10b; amendment 3 section 2.6; round 2 section D.4): one
        # output tool each, zone ``none``, so no zone is touched. The contract is the stage's
        # typed output; ``claim_set`` is the decomposition target and ``claim_selection`` the
        # selection stage's (``claimify_disambiguate`` is a prompt id, not a role -- F-14).
        "claimify_decompose": ("ingestion", [_output("martes.claim_set/2", "output_tool")]),
        "claimify_select": (
            "ingestion",
            [_output("martes.claim_selection/2", "output_tool")],
        ),
        "classifier": ("classifier", [_output("martes.policy_decision/1", "decision_route")]),
        "extract": ("ingestion", [_output("martes.extraction/2", "output_tool")]),
        # The C-08 helper role: the three helper tools, exactly as the reviewed allowlist
        # edit records them (N10; delta note 2; S-99s reviews the edit). ``web_search`` and
        # ``fetch_page`` reach the ``web`` zone; ``fetch_page``'s admitted set is the run's
        # own same-run provider results (code-owned, no contract); ``scholarly_search``'s
        # one works query per invocation is a ``service``-zone call.
        "helpers": (
            "helpers",
            [
                _function("web_search", "martes.helper_query/1", "web"),
                _function("fetch_page", None, "web"),
                _function("scholarly_search", "martes.helper_query/1", "service"),
            ],
        ),
        "interpret": ("martes", [_output("martes.query_spec/1", "output_tool")]),
        "transcribe": ("ingestion", [_output("martes.transcription/0", "output_tool")]),
        "write_up": ("martes", [_output("martes.write_up/1", "output_tool")]),
    }
)
