"""C-22/C-06 shared state (plan S-06a): the data directory, the SQLite database, the engine lock.

* ``prepare_data_directory`` -- the data directory, mode 0700 (``martes.state.datadir``);
* ``Database`` -- the SQLite metadata database in WAL mode (``martes.state.database``);
* ``acquire_engine_lock`` -- the exclusive data-directory lock (``martes.state.lock``);
* ``record_llm_call`` and friends -- the LLM-call ledger table (``martes.state.ledger``);
* ``start_run`` and friends -- the run row (``martes.state.runs``; A16; v2 admits ``ingest``);
* ``ensure_evidence_schema`` and friends -- the evidence and snapshot tables
  (``martes.state.evidence_schema``; written only by ``martes.evidence``);
* ``ensure_brief_schema`` and friends -- the brief rows (``martes.state.brief_schema``; S-96,
  manifest C2, written by the research arm);
* ``ensure_brief_outcome_schema`` and friends -- the child-outcome rows beside the brief rows
  (``martes.state.brief_schema``; one durable reason per child attempt);
* ``ensure_inbox_schema`` and friends -- the inbox-job rows (``martes.state.inbox_schema``;
  S-96, manifest C1, written by the acquisition arm);
* ``ensure_publication_schema`` and friends -- the publication row, the cross-store commit point
  (``martes.state.publication_schema``; plan S27, written by the wire pass);
* ``ensure_stage_schema`` and friends -- one terminal-state row per publication stage
  (``martes.state.stage_schema``; plan S27, written by the wire pass);
* ``ensure_crop_schema`` and friends -- the captioned-figure crop rows
  (``martes.state.crop_schema``; plan S09, written by the markdown stage);
* ``ensure_review_schema`` and friends -- the review queue rows (``martes.state.review_schema``;
  plan S11/S16, written by the extraction and claim stages);
* ``ensure_entity_merge_schema`` and friends -- the material identities and merge provenance
  (``martes.state.entity_merge_schema``; plan S12, written by the resolve stage);
* ``ensure_stage_spend_schema`` and friends -- the per-call metered split
  (``martes.state.stage_spend_schema``; plan S19, written by the wire pass).

The callers pass the data directory in: reading configuration is C-01's job, not this package's.
"""

from martes.state.brief_schema import (
    BRIEF_COLUMNS,
    BRIEF_OUTCOME_COLUMNS,
    BriefAngleRef,
    BriefOutcomeRow,
    BriefRow,
    ensure_brief_outcome_schema,
    ensure_brief_schema,
    read_brief_outcomes_for_run,
    read_briefs_for_run,
    write_brief,
    write_brief_outcome,
)
from martes.state.crop_schema import (
    CROP_COLUMNS,
    CROPS_COMPONENT,
    CROPS_SCHEMA_VERSION,
    ensure_crop_schema,
    read_crop,
    read_crops_for_publication,
    write_crops,
)
from martes.state.database import Database
from martes.state.datadir import (
    DATA_DIR_MODE,
    DB_FILE_NAME,
    LOCK_FILE_NAME,
    DataDirectory,
    prepare_data_directory,
)
from martes.state.entity_merge_schema import (
    ENTITY_MERGE_COLUMNS,
    ENTITY_MERGE_EVIDENCE_COLUMNS,
    ENTITY_MERGE_SOURCE_COLUMNS,
    ENTITY_MERGES_COMPONENT,
    ENTITY_MERGES_SCHEMA_VERSION,
    ensure_entity_merge_schema,
    read_entity_identities,
    read_entity_identity,
    read_review_status,
    write_entity_identity,
)
from martes.state.errors import (
    DataDirectoryUnsafe,
    EngineBusy,
    RunTransitionRefused,
    SchemaMismatch,
    StateError,
    StoreUnavailable,
)
from martes.state.evidence_schema import (
    EVIDENCE_COLUMNS,
    SnapshotRow,
    StoredEvidence,
    ensure_evidence_schema,
    insert_evidence,
    insert_snapshot,
    read_evidence_by_ids,
    read_evidence_for_run,
    read_snapshot_members,
    read_snapshot_row,
)
from martes.state.inbox_schema import (
    INBOX_COLUMNS,
    ensure_inbox_schema,
    insert_inbox_job,
    read_inbox_job,
    read_inbox_jobs_for_run,
)
from martes.state.ledger import (
    LlmCallRecord,
    LlmCallRow,
    ensure_ledger,
    migrate_ledger,
    read_llm_calls,
    record_llm_call,
)
from martes.state.lock import EngineLock, acquire_engine_lock
from martes.state.publication_schema import (
    PUBLICATION_COLUMNS,
    PUBLICATIONS_COMPONENT,
    PUBLICATIONS_SCHEMA_VERSION,
    VOCABULARY_STATS_COLUMNS,
    VocabularyStats,
    ensure_publication_schema,
    read_publication,
    read_publications,
    read_vocabulary_stats,
    write_publication,
    write_vocabulary_stats,
)
from martes.state.review_schema import (
    REVIEW_COLUMNS,
    REVIEW_COMPONENT,
    REVIEW_SCHEMA_VERSION,
    ReviewRow,
    ensure_review_schema,
    make_review_row,
    read_reviews_for_publication,
    review_columns_of_row,
    write_review,
)
from martes.state.runs import (
    BIND_CHECK_VALUES,
    RUN_COLUMNS,
    RunRow,
    RunStart,
    ensure_runs,
    finish_run,
    read_run,
    set_daemon_bind_check,
    set_query_spec,
    start_run,
)
from martes.state.stage_schema import (
    STAGE_COLUMNS,
    STAGES_COMPONENT,
    STAGES_SCHEMA_VERSION,
    ensure_stage_schema,
    read_stage,
    read_stages_for_publication,
    write_stage,
)
from martes.state.stage_spend_schema import (
    STAGE_SPEND_COLUMNS,
    STAGE_SPEND_COMPONENT,
    STAGE_SPEND_SCHEMA_VERSION,
    StageSpendRow,
    ensure_stage_spend_schema,
    read_stage_spend,
    write_stage_spend,
)
from martes.state.term_mapping_schema import (
    TERM_MAPPING_COLUMNS,
    TERM_MAPPINGS_COMPONENT,
    TERM_MAPPINGS_SCHEMA_VERSION,
    TermMappingRow,
    append_term_mapping,
    ensure_term_mapping_schema,
    read_term_mappings,
)
from martes.state.term_occurrence_schema import (
    TERM_OCCURRENCE_COLUMNS,
    TERM_OCCURRENCES_COMPONENT,
    TERM_OCCURRENCES_SCHEMA_VERSION,
    ensure_term_occurrence_schema,
    read_publications_for_term,
    write_term_occurrences,
)

__all__ = [
    "BRIEF_COLUMNS",
    "BRIEF_OUTCOME_COLUMNS",
    "BIND_CHECK_VALUES",
    "CROPS_COMPONENT",
    "CROPS_SCHEMA_VERSION",
    "CROP_COLUMNS",
    "DATA_DIR_MODE",
    "DB_FILE_NAME",
    "ENTITY_MERGE_COLUMNS",
    "ENTITY_MERGES_COMPONENT",
    "ENTITY_MERGES_SCHEMA_VERSION",
    "ENTITY_MERGE_EVIDENCE_COLUMNS",
    "ENTITY_MERGE_SOURCE_COLUMNS",
    "EVIDENCE_COLUMNS",
    "INBOX_COLUMNS",
    "LOCK_FILE_NAME",
    "PUBLICATIONS_COMPONENT",
    "PUBLICATIONS_SCHEMA_VERSION",
    "PUBLICATION_COLUMNS",
    "REVIEW_COLUMNS",
    "REVIEW_COMPONENT",
    "REVIEW_SCHEMA_VERSION",
    "RUN_COLUMNS",
    "STAGES_COMPONENT",
    "STAGES_SCHEMA_VERSION",
    "STAGE_COLUMNS",
    "STAGE_SPEND_COLUMNS",
    "STAGE_SPEND_COMPONENT",
    "STAGE_SPEND_SCHEMA_VERSION",
    "TERM_MAPPINGS_COMPONENT",
    "TERM_MAPPINGS_SCHEMA_VERSION",
    "TERM_MAPPING_COLUMNS",
    "TERM_OCCURRENCES_COMPONENT",
    "TERM_OCCURRENCES_SCHEMA_VERSION",
    "TERM_OCCURRENCE_COLUMNS",
    "VOCABULARY_STATS_COLUMNS",
    "BriefAngleRef",
    "BriefOutcomeRow",
    "BriefRow",
    "DataDirectory",
    "DataDirectoryUnsafe",
    "Database",
    "EngineBusy",
    "EngineLock",
    "LlmCallRecord",
    "LlmCallRow",
    "ReviewRow",
    "RunRow",
    "RunStart",
    "RunTransitionRefused",
    "SchemaMismatch",
    "SnapshotRow",
    "StageSpendRow",
    "StateError",
    "StoreUnavailable",
    "StoredEvidence",
    "TermMappingRow",
    "VocabularyStats",
    "acquire_engine_lock",
    "append_term_mapping",
    "ensure_brief_outcome_schema",
    "ensure_brief_schema",
    "ensure_crop_schema",
    "ensure_entity_merge_schema",
    "ensure_evidence_schema",
    "ensure_inbox_schema",
    "ensure_ledger",
    "ensure_publication_schema",
    "ensure_review_schema",
    "ensure_runs",
    "ensure_stage_schema",
    "ensure_stage_spend_schema",
    "ensure_term_mapping_schema",
    "ensure_term_occurrence_schema",
    "finish_run",
    "insert_evidence",
    "insert_inbox_job",
    "insert_snapshot",
    "make_review_row",
    "migrate_ledger",
    "prepare_data_directory",
    "read_briefs_for_run",
    "read_brief_outcomes_for_run",
    "read_crop",
    "read_crops_for_publication",
    "read_entity_identities",
    "read_entity_identity",
    "read_evidence_by_ids",
    "read_evidence_for_run",
    "read_inbox_job",
    "read_inbox_jobs_for_run",
    "read_llm_calls",
    "read_publication",
    "read_publications",
    "read_publications_for_term",
    "read_review_status",
    "read_reviews_for_publication",
    "read_run",
    "read_snapshot_members",
    "read_snapshot_row",
    "read_stage",
    "read_stage_spend",
    "read_stages_for_publication",
    "read_term_mappings",
    "read_vocabulary_stats",
    "record_llm_call",
    "review_columns_of_row",
    "set_daemon_bind_check",
    "set_query_spec",
    "start_run",
    "write_brief",
    "write_brief_outcome",
    "write_crops",
    "write_entity_identity",
    "write_publication",
    "write_review",
    "write_stage",
    "write_stage_spend",
    "write_term_occurrences",
    "write_vocabulary_stats",
]
