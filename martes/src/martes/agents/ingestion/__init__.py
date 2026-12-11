"""``agents.ingestion``: the M3 ingestion roles' one call site (design §B.6.5; plan S11).

M3's four ingestion roles — ``transcribe``, ``extract``, ``claimify_select``,
``claimify_decompose`` — each hold exactly their one output tool (C-03; S10b). Design §B.6.5
(O-SEC-10) requires that an ingestion agent's tool set is verified at construction:
``REGISTRY.verify_agent_tools(role, names)`` before the agent is built, so a role that gained a
function tool cannot be constructed with the output tool alone and silently drop it.

The product's typed-output call path is ``martes.llm.DaemonClient.chat``: it binds the pass,
builds the agent for the prompt's contract, meters and ledgers the call. This package puts the
verification in front of that call, as ``chat_ingestion``, and derives the model role from the
registry rather than from the caller. **Moving the ``Agent`` construction itself into this
package is the wire pass's (S28)** — ``llm/client.py`` is outside the extraction lane's write
fence, and the agent-construction scan rule is GRAPH's (S14) and the wire's (S28). Until S28
lands it, this module is the single **ingestion** call site and the verification the design asks
for; ``DaemonClient.chat`` stays the M1/M2 path it already is.
"""

from martes.agents.ingestion.agent import (
    EXTRACT_ROLE,
    INGESTION_ROLES,
    IngestionChat,
    IngestionRefused,
    chat_ingestion,
    verify_ingestion_role,
)

__all__ = [
    "EXTRACT_ROLE",
    "INGESTION_ROLES",
    "IngestionChat",
    "IngestionRefused",
    "chat_ingestion",
    "verify_ingestion_role",
]
