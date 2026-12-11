"""C-06 ``llm``: the only module that talks to models (design T-3 C-06; T-4; plan S-06).

* ``DaemonClient`` -- the daemon client: startup floor checks, remote-role chat under a pass,
  the embedding role with the before/after identity check, the classifier's decision calls on
  ``/v1/systemone`` (``martes.llm.client``); ``classify`` (the product call over a
  ``RequestDerived``) and ``classify_fixed`` (the startup probe's package-fixed bodies, S-83);
* ``RoleRegistry`` / ``build_registry`` -- the role registry (``martes.llm.roles``);
* ``StructuredInputPass`` -- the shipped-fixture pass (``martes.llm.passes``);
* ``GatePass`` / ``GatePassIssuer`` -- the run's gate pass and the issuer C-02 calls
  (``martes.llm.gate``); ``RenderPass`` / ``RenderMinter`` -- the page-image pass and the mint
  the vision transcriber takes; ``DocumentPass`` / ``DocumentIssuer`` -- the admitted-document
  pass and the run-bound issuer the document lane mints through; ``ClassifierReply`` -- the sealed
  record of one decision call; ``DecisionAnswers`` -- the two validated numeric answers it carries
  (``martes.llm.classifier``);
* ``PromptRegistry`` -- the verified prompt templates (``martes.llm.prompts``);
* ``LedgeredModel`` -- the pass-checked, ledgered remote-role model (``martes.llm.model``);
* the named errors (``martes.llm.errors``).

Importing this package turns off pydantic-ai's first-run terminal banner: martes owns its
output, and nothing outside C-23 writes to the standard streams (K-31).
"""

import pydantic_ai

from martes.llm.classifier import ClassifierReply, DecisionAnswers
from martes.llm.client import (
    NO_KEY,
    OUTPUT_RETRIES,
    ChatResult,
    DaemonClient,
    DaemonStartup,
    DaemonVersion,
    RoleReport,
)
from martes.llm.embeddings import EmbeddingResult
from martes.llm.errors import (
    DocumentPassRefused,
    GatePassRefused,
    LlmError,
    LlmPathRefused,
    ModelIdentityChanged,
    ModelUnavailable,
    OaEgressRefused,
    TypedOutputFailed,
    ValidationFailed,
)
from martes.llm.gate import (
    DOCUMENT_PASS_MODEL_ROLE,
    DocumentIssuer,
    DocumentPass,
    GatePass,
    GatePassIssuer,
    RenderMinter,
    RenderPass,
)
from martes.llm.identity import TagEntry
from martes.llm.listen import ListenReport
from martes.llm.model import CONTRACT_OUTPUT_MODES, TRANSIENT_RETRIES, LedgeredModel, OutputMode
from martes.llm.passes import PayloadClass, StructuredInputPass
from martes.llm.prompts import PromptRegistry, PromptTemplate, package_prompt_registry
from martes.llm.roles import (
    CLASSIFIER_PENDING,
    ROLE_SPECS,
    RoleBinding,
    RoleRegistry,
    RoleSpec,
    build_registry,
)

pydantic_ai.BANNER_ENABLED = False

__all__ = [
    "CLASSIFIER_PENDING",
    "CONTRACT_OUTPUT_MODES",
    "DOCUMENT_PASS_MODEL_ROLE",
    "NO_KEY",
    "OUTPUT_RETRIES",
    "ROLE_SPECS",
    "TRANSIENT_RETRIES",
    "ChatResult",
    "ClassifierReply",
    "DaemonClient",
    "DaemonStartup",
    "DaemonVersion",
    "DecisionAnswers",
    "DocumentIssuer",
    "DocumentPass",
    "DocumentPassRefused",
    "EmbeddingResult",
    "GatePass",
    "GatePassIssuer",
    "GatePassRefused",
    "LedgeredModel",
    "ListenReport",
    "LlmError",
    "LlmPathRefused",
    "ModelIdentityChanged",
    "ModelUnavailable",
    "OaEgressRefused",
    "OutputMode",
    "PayloadClass",
    "PromptRegistry",
    "PromptTemplate",
    "RenderMinter",
    "RenderPass",
    "RoleBinding",
    "RoleRegistry",
    "RoleReport",
    "RoleSpec",
    "StructuredInputPass",
    "TagEntry",
    "TypedOutputFailed",
    "ValidationFailed",
    "build_registry",
    "package_prompt_registry",
]
