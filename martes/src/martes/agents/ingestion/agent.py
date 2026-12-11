"""The ingestion roles' one call site: verify the tool set, then the metered, pass-checked chat.

See the package docstring for the design obligation (O-SEC-10) and the S28 seam. Two functions:

* :func:`verify_ingestion_role` — the construction precondition. It refuses a role that is not one
  of the four ingestion roles, and it asks the C-03 registry whether that role's tool set is
  **exactly** the one output tool this call path binds. ``verify_agent_tools`` compares the names
  the caller is about to bind against the registry's set, so the name passed here is the literal
  ``final_result`` pydantic-ai gives the output tool — never the registry's own list, which would
  make the check tautological.
* :func:`chat_ingestion` — verifies first, then the O-SEC-3 egress gate over the job's own row,
  then delegates to the product's typed-output call with the model role the registry records for
  the agent role (``extract`` → ``ingestion``). Nothing is re-metered or re-ledgered here:
  ``DaemonClient.chat`` already does both.

Fail closed: a refusal carries a closed reason code and never the role or tool name it was given.
"""

from __future__ import annotations

from typing import Final, Protocol

from martes.contracts.inbox_job import InboxJob
from martes.llm import ChatResult, DocumentPass, GatePass, StructuredInputPass
from martes.llm.oa_gate import require_oa_egress
from martes.tools import OUTPUT_TOOL_NAME, REGISTRY, ToolRegistry

__all__ = [
    "EXTRACT_ROLE",
    "INGESTION_ROLES",
    "IngestionChat",
    "IngestionRefused",
    "chat_ingestion",
    "verify_ingestion_role",
]

# The four M3 ingestion roles of the C-03 registry (S10b; amendment 3 §2.6). An alias of the
# registry's names, filtered to the output-only ingestion set: a role added to ``M3_ROLES`` for
# another purpose is not silently callable through this helper.
INGESTION_ROLES: Final = ("transcribe", "extract", "claimify_select", "claimify_decompose")
EXTRACT_ROLE: Final = "extract"


class IngestionRefused(Exception):  # noqa: N818 -- a refusal signal, like ToolRefused
    """The ingestion call site refused a role. Fixed text, a reason code, no name echoed."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("an ingestion call was refused")
        self.reason_code = reason_code


class IngestionChat(Protocol):
    """The one call this module makes: ``DaemonClient.chat``'s typed-output signature."""

    async def chat(
        self,
        role: str,
        prompt_id: str,
        granted: StructuredInputPass | GatePass | DocumentPass,
    ) -> ChatResult: ...


def verify_ingestion_role(role: str, *, registry: ToolRegistry = REGISTRY) -> None:
    """Refuse unless ``role`` is an ingestion role whose tool set is exactly its output tool."""
    if role not in INGESTION_ROLES:
        raise IngestionRefused("not_an_ingestion_role")
    registry.verify_agent_tools(role, [OUTPUT_TOOL_NAME])


async def chat_ingestion(
    chat: IngestionChat,
    *,
    role: str,
    prompt_id: str,
    granted: StructuredInputPass | GatePass | DocumentPass,
    row: InboxJob,
    registry: ToolRegistry = REGISTRY,
) -> ChatResult:
    """One verified, gated ingestion-role typed-output call over the product's metered chat path.

    ``row`` is the job's own ``martes.inbox/2`` row (read with ``read_inbox_job``), not a
    newest-for-DOI read. The gate runs before the request is constructed, so a refused row
    reaches no transport.
    """
    verify_ingestion_role(role, registry=registry)
    require_oa_egress(row)
    return await chat.chat(registry.model_role(role), prompt_id, granted)
