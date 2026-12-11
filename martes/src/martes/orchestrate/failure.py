"""How a failed run is named: closed reason code, error class and exit code (T-4, T-6).

A stage line of the S-31 registry (``triage_interpret`` and the other six) may carry only a
``reason_code`` from the registry's ``failure_reason_code`` vocabulary and the one ``error_type``
class ``error_type_for_reason`` gives that reason (``martes.obs.records.m1_event_issues``).
An exception's own ``reason_code`` (for example ``daemon_version_unreadable``) is open detail and
would be refused on such a line, so a stage names its failure through this table instead.

The exit codes are the T-4 table. Classes are matched by name along the exception's MRO, the way
``martes.cli.exit_codes`` does, so this module imports none of the packages that define them (and
none of the CLI, which imports C-19). A unit test pins every code here against the CLI table.
Where a named error carries its own ``exit_code`` (``DossierError``, ``HazardError``,
``PolicyRefusal``, ``SpendCapReached``) that code is used. Anything unnamed is an internal error,
exit 70, outside the product table: ``status_for_exit`` returns ``None`` for it.

Nothing here reads an exception's message, arguments or chain: only its class names, its
``reason_code`` for the policy refusal and its integer ``exit_code``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from martes.obs.records import error_type_for_reason
from martes.state.runs import RunStatus

__all__ = [
    "INTERNAL_ERROR_EXIT",
    "INTERNAL_REASON",
    "REASON_EXIT_CODES",
    "Failure",
    "exit_for_reason",
    "failure_of",
    "status_for_exit",
]

INTERNAL_ERROR_EXIT: Final = 70
INTERNAL_REASON: Final = "internal_error"
_CLASSIFIER_UNAVAILABLE: Final = "classifier_unavailable"

# class name -> (closed failure reason, exit code)
_BY_CLASS: Final[dict[str, tuple[str, int]]] = {
    "DependencyUnavailable": ("dependency_unavailable", 3),
    "ModelUnavailable": ("dependency_unavailable", 3),
    "StoreUnavailable": ("dependency_unavailable", 3),
    "DependencyAuthFailed": ("dependency_auth_failed", 3),
    "DependencyRateLimited": ("dependency_rate_limited", 3),
    "TypedOutputFailed": ("typed_output_failed", 4),
    # A refused pass is a validation failure on the run path (S-99c F4): unclassified it was
    # internal/exit 70, a code the run row cannot hold, and the row stayed ``running``.
    "PassContentRefused": ("validation_failed", 4),
    # A mis-wired document pass is a run-path validation failure too (S88): unclassified it was
    # internal/exit 70, so a mint refusal or a pass that does not match its inbox row left the run
    # row ``running`` (the measured S77 attempt-2 defect, row ``a0725c06be66a65c``).
    "DocumentPassRefused": ("validation_failed", 4),
    # An audit row refused by its own kind's shape escapes the helper tool as a validation
    # failure on the run path (S-99c r2 F7 / F4-recurrence): unclassified it was internal/exit
    # 70, a code the run row cannot hold, and the row stayed ``running``.
    "AuditRowInvalid": ("validation_failed", 4),
    "ValidationFailed": ("validation_failed", 4),
    "ContractInvalid": ("validation_failed", 4),
    "DossierError": ("validation_failed", 4),
    "HazardError": ("validation_failed", 4),
    "RankInputInvalid": ("validation_failed", 4),
    "EvidenceQueryUnderspecified": ("validation_failed", 4),
    "EngineBusy": ("engine_busy", 5),
    "ConfigError": ("configuration_error", 6),
    "ConfigLocked": ("configuration_error", 6),
    "ConfigInvalid": ("configuration_error", 6),
    "EgressPolicyInvalid": ("configuration_error", 6),
    "TelemetryConfigError": ("configuration_error", 6),
    "TelemetryAlreadyConfigured": ("configuration_error", 6),
    "UnknownSecretVariable": ("configuration_error", 6),
    "EgressRefused": ("dependency_unavailable", 3),
    # The O-SEC-3 egress gate's refusal (S32) is exit 6, the same bucket as the other
    # configuration-shaped refusals; the stage row records the finer ``egress_refused`` code.
    # This entry mirrors ``cli.exit_codes.NAMED_ERROR_EXIT_CODES``: the failure-table test pins
    # the two tables together, so a name added to one is added here with the same code.
    "OaEgressRefused": ("configuration_error", 6),
    "ModelIdentityChanged": ("configuration_error", 6),
    "DataDirectoryUnsafe": ("configuration_error", 6),
    # The state migration's refusal (S63): its own named class at exit 6, mirroring the CLI table
    # so the run row records a configuration fault, not an unclassified 70.
    "StateMigrationRefused": ("configuration_error", 6),
    "AuditKeyMissing": ("configuration_error", 6),
    "AuditKeyUnreadable": ("configuration_error", 6),
    "AuditKeyInvalid": ("configuration_error", 6),
    "SpendCapReached": ("spend_cap_reached", 7),
    "DependencyQuotaExhausted": ("quota_exhausted", 8),
}
# reason -> exit code for a stage row a machine **returned** rather than raised (S37).
#
# ``run_pipeline`` closes the run row from the row's own ``reason_code``, so every reason a
# stage row can carry must name an exit. The vocabulary is closed: the S-31 registry's
# ``error_type_for_reason`` keys (``obs/schema/m1_events.json`` and ``m2_events.json``) plus the
# stage-local literals of the modules that build the eleven rows (see
# ``tests/unit/orchestrate/test_run_close.py``). These are the T-4 codes: where a reason is the
# closed name a class in ``_BY_CLASS`` produces, the code here is that class's code, and a test
# pins the two tables together so a name added to one is added here with the same exit.
REASON_EXIT_CODES: Final[dict[str, int]] = {
    # ---- policy refusals (exit 2): the PolicyRefusal family and the helper/minting refusals --
    "policy_refused": 2,
    "not_configured": 2,
    "model_tag_absent": 2,
    "model_not_found": 2,
    "transport_error": 2,
    "daemon_error": 2,
    "timeout": 2,
    "response_invalid": 2,
    "value_non_finite": 2,
    "value_out_of_range": 2,
    "choice_inconsistent": 2,
    "other": 2,
    "brief_doi_unsourced": 2,
    "brief_pointer_text": 2,
    "brief_angle_mismatch": 2,
    "query_empty": 2,
    "page_cap": 2,
    "query_cap": 2,
    # ---- dependency faults (exit 3) ---------------------------------------------------------
    "dependency_unavailable": 3,
    "dependency_auth_failed": 3,
    "dependency_rate_limited": 3,
    "store_unavailable": 3,
    # The egress zone's time cap (`egress/errors.py`): the same class as the other dependency
    # faults. A returned stage row carries this finer code, and without it the chain's exit
    # mapping fell through to 70 while the run row held 3 (V15's ontology timeout, run
    # ``526b778a5cf33fd4``).
    "egress_timeout": 3,
    # ``PolicyRefusal`` with ``classifier_unavailable`` is the one policy refusal at exit 3.
    "classifier_unavailable": 3,
    # ---- validation refusals (exit 4): a bad or incomplete record, never a down dependency ---
    "typed_output_failed": 4,
    "validation_failed": 4,
    "classifier_envelope_invalid": 4,
    # The ontology stage's vocabulary refusal (the M3 map's ValidationFailed class) and
    # its CAS refusal. ``request_limit_reached``/``typed_output_wrong_contract`` are the model
    # path's own typed-output codes the stage forwards.
    "paper_vocabulary_refused": 4,
    "vocabulary_cas_refused": 4,
    # The ontology stage's own 240 s per-call budget stop (V14s-L). A stage-local wall budget is the
    # same class as ``parser_timeout``/``wall_clock_exceeded`` -- the run's own sizing is at fault,
    # not a down dependency -- so it is exit 4, never 3.
    "ontology_subcall_latency_exceeded": 4,
    # A generated shape that is vacuous or whose class has no instance refuses the paper before
    # the SHACL gate; it is a validation fault of the run's own plan, exit 4.
    "generated_shape_refused": 4,
    "request_limit_reached": 4,
    "typed_output_wrong_contract": 4,
    # The parse stage's own reasons (``contracts.parse_job``) and the parser's closed set.
    "parser_timeout": 4,
    "parser_failed": 4,
    "parser_output_hash_mismatch": 4,
    "parser_output_bytes_mismatch": 4,
    "parser_output_incomplete": 4,
    "parser_output_oversized": 4,
    "parser_output_unexpected_extra": 4,
    "pdf_sha256_mismatch": 4,
    "pdf_unreadable": 4,
    "pdf_encrypted": 4,
    "pdf_bytes_over_budget": 4,
    "pages_over_budget": 4,
    "wall_clock_exceeded": 4,
    "spans_over_budget": 4,
    "decoded_px_over_budget": 4,
    "decompression_ratio_exceeded": 4,
    "out_bytes_over_budget": 4,
    "crops_over_budget": 4,
    "markdown_empty": 4,
    "parser_crashed": 4,
    # The markdown stage and the canonical/crop comparisons it reads.
    "markdown_unavailable": 4,
    "markdown_sha256_mismatch": 4,
    "markdown_sidecar_mismatch": 4,
    "markdown_sentence_hash_mismatch": 4,
    "markdown_page_markers": 4,
    "markdown_not_canonical": 4,
    "markdown_digest_mismatch": 4,
    "markdown_line_before_page": 4,
    "markdown_marker_absent": 4,
    "markdown_marker_malformed": 4,
    "markdown_page_offset": 4,
    "markdown_sentence_count": 4,
    "markdown_sentence_unrecorded": 4,
    "crop_object_absent": 4,
    "caption_anchor_absent": 4,
    "crop_panel_count_mismatch": 4,
    "crop_panels_missing": 4,
    "page_render_absent": 4,
    "transcription_unavailable": 4,
    "transcription_span_absent": 4,
    "transcription_disputed": 4,
    # The extraction and claimify stages' input refusals.
    "source_object_absent": 4,
    "parse_invalid": 4,
    "parse_unavailable": 4,
    "parse_sidecar_unwritable": 4,
    "provenance_reason_absent": 4,
    "provenance_sentence_absent": 4,
    # V14j D1: a reply may cite only a sentence the input document numbered ``s1..sN``; an unknown
    # or out-of-list ``sentence_id`` is the resolver's refusal (exit 4, a bad reply).
    "sentence_hash_unresolved": 4,
    "conflicting_values": 4,
    "decomposition_result_absent": 4,
    "extraction_publication_mismatch": 4,
    "selection_sentences_incomplete": 4,
    # The graph, publish and vector seams' refusals.
    "graph_input_incomplete": 4,
    "graph_publication_mismatch": 4,
    "graph_cas_refused": 4,
    "graph_expansion_refused": 4,
    "claim_ids_mismatch": 4,
    "publication_row_absent": 4,
    "publication_not_committable": 4,
    "publication_row_incomplete": 4,
    "publication_graph_absent": 4,
    "publication_already_committed": 4,
    "publication_without_claims": 4,
    "swept_uncommitted": 4,
    "collection_preflight_required": 4,
    "point_graph_mismatch": 4,
    "point_count_mismatch": 4,
    "point_id_invalid": 4,
    "vector_store_error": 4,
    "vector_store_not_ready": 4,
    "embedding_dimension_mismatch": 4,
    # The wire pass's own input and identity checks.
    "extraction_absent": 4,
    "claims_absent": 4,
    "graph_absent": 4,
    "admission_content_absent": 4,
    "entity_write_refused": 4,
    "claim_origin_not_vectorisable": 4,
    "stage_failed": 4,
    "disputed": 4,
    "numeric_text_layer_absent": 4,
    "numeric_dispute": 4,
    # ---- engine busy (exit 5) ---------------------------------------------------------------
    "engine_busy": 5,
    # ---- configuration and egress refusals (exit 6) -----------------------------------------
    "configuration_error": 6,
    "egress_refused": 6,
    # The wire pass was handed no audit writer, so the ontology stage cannot produce the
    # ``vocabulary_digest`` its audit row carries (V7).
    "audit_unavailable": 6,
    "robots_disallowed": 6,
    "robots_unreachable": 6,
    "robots_auth_denied": 6,
    "robots_rate_limited": 6,
    "robots_crawl_delay_too_long": 6,
    "version_below_floor": 6,
    "probe_tag_absent": 6,
    "digest_mismatch": 6,
    "remote_model_set": 6,
    "remote_host_set": 6,
    "remote_name_form": 6,
    "shape_not_refused": 6,
    "polarity_below_operating_point": 6,
    "probe_transport_unavailable": 6,
    "probe_boundary_refused": 6,
    "probe_timeout": 6,
    "probe_daemon_error": 6,
    "argument_not_doi": 6,
    "credential_absent": 6,
    "collection_config_mismatch": 6,
    "embedding_identity_mismatch": 6,
    # ---- spend cap (exit 7) and quota (exit 8) ----------------------------------------------
    "spend_cap_reached": 7,
    "quota_exhausted": 8,
    # ---- internal errors (exit 70): outside the run-row table; the closer raises, never
    # silently leaves the row ``running``. The gate codes are internal per the C-06 docstring. --
    "internal_error": INTERNAL_ERROR_EXIT,
    "gate_layer1_not_passed": INTERNAL_ERROR_EXIT,
    "gate_reply_not_from_this_run": INTERNAL_ERROR_EXIT,
    "gate_layer2_not_allow": INTERNAL_ERROR_EXIT,
    "gate_issuer_run_mismatch": INTERNAL_ERROR_EXIT,
    "gate_pass_already_issued": INTERNAL_ERROR_EXIT,
    "gate_pass_not_minted": INTERNAL_ERROR_EXIT,
}
_FINAL_STATUS: Final[dict[int, RunStatus]] = {0: "complete", 1: "partial", 2: "refused"}


@dataclass(frozen=True)
class Failure:
    """A failure as a stage line and the run row record it: all three fields are closed."""

    reason_code: str
    error_type: str
    exit_code: int


def _own_exit(exc: BaseException, default: int) -> int:
    code = getattr(exc, "exit_code", None)
    if type(code) is int and 2 <= code <= 8:
        return code
    return default


def failure_of(exc: BaseException) -> Failure:
    """The closed failure record of ``exc`` (see the module docstring)."""
    reason = INTERNAL_REASON
    code = INTERNAL_ERROR_EXIT
    for cls in type(exc).__mro__:
        name = cls.__name__
        if name == "PolicyRefusal":
            own = getattr(exc, "reason_code", None)
            reason = _CLASSIFIER_UNAVAILABLE if own == _CLASSIFIER_UNAVAILABLE else "policy_refused"
            code = _own_exit(exc, 3 if reason == _CLASSIFIER_UNAVAILABLE else 2)
            break
        known = _BY_CLASS.get(name)
        if known is not None:
            reason, code = known[0], _own_exit(exc, known[1])
            break
    error_type = error_type_for_reason(reason)
    if error_type is None:
        return Failure(INTERNAL_REASON, "UnclassifiedError", INTERNAL_ERROR_EXIT)
    return Failure(reason, error_type, code)


def status_for_exit(exit_code: int) -> RunStatus | None:
    """The run row status an exit code ends in, or ``None`` outside the product table."""
    if exit_code in _FINAL_STATUS:
        return _FINAL_STATUS[exit_code]
    if 3 <= exit_code <= 8:
        return "failed"
    return None


def exit_for_reason(reason: str | None) -> int | None:
    """The exit code a **returned** stage row's reason names, or ``None`` when unmapped.

    The run that reaches this call did not raise: the stage machine returned a terminal row
    (S37). ``None`` — for an absent reason or one outside :data:`REASON_EXIT_CODES` — is an
    internal inconsistency the caller must surface loudly, never a success and never a silent
    ``running`` row.
    """
    if reason is None:
        return None
    return REASON_EXIT_CODES.get(reason)
