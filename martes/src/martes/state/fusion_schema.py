"""The fusion run rows: DOI outcomes, store queries, coverage cells, citations (§4.3, §4.4,
§4.14, §4.17.2).

Five tables, one component:

* ``doi_outcome`` — one per (run, round, DOI): the terminal lifecycle state and its fixed reason
  (``des:383``). The DOI is **plain**, not hashed: it is the join key to ``retraction`` and to the
  publications store, and the "hashes and ids only" rule covers the two tables below.
* ``store_query`` — one per store call (``des:198``): the stage, the store, the template id
  (graph) or collection name (claims), the hash of the binding values, the row and duration
  counts. Binding *values* are hashed; no request, question or cell text is stored.
* ``coverage_cell`` — one per (run, candidate, property, source) cell (``des:209``): a
  closed state and its closed reason code. No value, evidence id, DOI or free text, so F-COV2's
  ``7 × |P| × 4`` count is a row count.
* ``snapshot_paper_member`` — the paper items a snapshot froze (``des:232``): ids and hashes.
* ``run_citation`` — the publications one stored result cites (``des:353``); the retraction
  re-render reads it to know which runs a new retraction touches.

The ``doi_outcome`` row is per round because the round loop may re-nominate, so its primary key
is ``(run_id, round, doi)``; F-W1's "exactly one terminal row" is a read-side predicate over the
terminal states. ``coverage_cell`` is keyed by the candidate's canonical id,
not by a composition key: a candidate with no reduced key still has a row.

No table here is immutable: retention prunes the run-scoped rows on the run-row horizon, and the
paper-snapshot/citation rows live while their run row does (``des:404-405``). The two tables that
must never disappear — ``retraction`` and ``review_decision`` — are separate components.
"""

from __future__ import annotations

from typing import Final

from martes.state.database import Database

__all__ = [
    "COVERAGE_CELL_COLUMNS",
    "COVERAGE_CELL_REASONS",
    "COVERAGE_CELL_SOURCES",
    "COVERAGE_CELL_STATES",
    "DOI_OUTCOME_COLUMNS",
    "DOI_OUTCOME_STATES",
    "FUSION_COMPONENT",
    "FUSION_SCHEMA_VERSION",
    "RUN_CITATION_COLUMNS",
    "SNAPSHOT_PAPER_MEMBER_COLUMNS",
    "STORE_QUERY_COLUMNS",
    "ensure_fusion_schema",
]

FUSION_COMPONENT: Final = "fusion"
# New component, version 1. A different recorded version raises SchemaMismatch; the state layer
# has no migration path.
FUSION_SCHEMA_VERSION: Final = 1

DOI_OUTCOME_STATES: Final = (
    "refused",
    "abstract_only",
    "published",
    "quarantined",
    "pending",
)
# The states that carry a fixed reason code: a refusal, a quarantine, a wait that did not finish.
_REASONED_STATES_SQL: Final = "'refused', 'quarantined', 'pending'"

COVERAGE_CELL_SOURCES: Final = ("mp", "optimade", "graph", "claims")
COVERAGE_CELL_STATES: Final = ("covered", "gap", "conflict")
# The closed nine of ``des:204``.
COVERAGE_CELL_REASONS: Final = (
    "no_value",
    "source_unavailable",
    "profile_property_absent",
    "no_extraction_profile",
    "polymorph_unresolved",
    "provenance_unresolved",
    "published_under_other_profile",
    "values_disagree",
    "research_disabled",
)
_COVERAGE_SOURCES_SQL: Final = ", ".join(f"'{name}'" for name in COVERAGE_CELL_SOURCES)
_COVERAGE_STATES_SQL: Final = ", ".join(f"'{name}'" for name in COVERAGE_CELL_STATES)
_COVERAGE_REASONS_SQL: Final = ", ".join(f"'{name}'" for name in COVERAGE_CELL_REASONS)
_DOI_STATES_SQL: Final = ", ".join(f"'{name}'" for name in DOI_OUTCOME_STATES)

DOI_OUTCOME_COLUMNS: Final = (
    "run_id",
    "round",
    "doi",
    "publication_id",
    "job_id",
    "state",
    "reason_code",
    "decided_at",
)
STORE_QUERY_COLUMNS: Final = (
    "run_id",
    "seq",
    "stage",
    "store",
    "template_id",
    "collection",
    "binding_sha256",
    "row_count",
    "duration_ms",
)
COVERAGE_CELL_COLUMNS: Final = (
    "run_id",
    "candidate_key",
    "property_id",
    "source",
    "state",
    "reason_code",
)
SNAPSHOT_PAPER_MEMBER_COLUMNS: Final = (
    "snapshot_id",
    "evidence_id",
    "publication_id",
    "content_hash",
)
RUN_CITATION_COLUMNS: Final = ("run_id", "publication_id")

_RUN_ID: Final = "length(run_id) BETWEEN 1 AND 64 AND run_id NOT GLOB '*[^0-9a-z]*'"
_PUBLICATION_ID: Final = (
    "length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'"
    " AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'"
)
_SHA256: Final = "length({column}) = 64 AND {column} NOT GLOB '*[^0-9a-f]*'"
_DOI: Final = "length(doi) BETWEEN 8 AND 512 AND doi NOT GLOB '*[^!-~]*'"

_DDL: Final = (
    f"""
    CREATE TABLE doi_outcome (
        run_id TEXT NOT NULL CHECK ({_RUN_ID}),
        round INTEGER NOT NULL CHECK (round >= 1),
        doi TEXT NOT NULL CHECK ({_DOI}),
        publication_id TEXT
            CHECK (publication_id IS NULL OR ({_PUBLICATION_ID})),
        job_id TEXT
            CHECK (job_id IS NULL OR (length(job_id) BETWEEN 1 AND 128
                   AND job_id NOT GLOB '*[^A-Za-z0-9_.:\\-]*')),
        state TEXT NOT NULL CHECK (state IN ({_DOI_STATES_SQL})),
        reason_code TEXT CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
            AND reason_code GLOB '[a-z]*' AND reason_code NOT GLOB '*[^a-z0-9_]*')),
        decided_at TEXT NOT NULL CHECK (length(decided_at) = 20),
        PRIMARY KEY (run_id, round, doi),
        CHECK ((state IN ({_REASONED_STATES_SQL})) = (reason_code IS NOT NULL)),
        CHECK ((state = 'published') = (publication_id IS NOT NULL)),
        CHECK (state <> 'refused' OR job_id IS NULL)
    ) STRICT
    """,
    "CREATE INDEX doi_outcome_run ON doi_outcome (run_id, decided_at)",
    f"""
    CREATE TABLE store_query (
        run_id TEXT NOT NULL CHECK ({_RUN_ID}),
        seq INTEGER NOT NULL CHECK (seq >= 1),
        stage TEXT NOT NULL CHECK (length(stage) BETWEEN 1 AND 64
            AND stage GLOB '[a-z]*' AND stage NOT GLOB '*[^a-z0-9_]*'),
        store TEXT NOT NULL CHECK (store IN ('graph', 'claims')),
        template_id TEXT CHECK (template_id IS NULL OR (length(template_id) BETWEEN 1 AND 64
            AND template_id GLOB '[a-z]*' AND template_id NOT GLOB '*[^a-z0-9_.]*')),
        collection TEXT CHECK (collection IS NULL OR (length(collection) BETWEEN 1 AND 64
            AND collection GLOB '[a-z]*' AND collection NOT GLOB '*[^a-z0-9_]*')),
        binding_sha256 TEXT NOT NULL CHECK ({_SHA256.format(column="binding_sha256")}),
        row_count INTEGER NOT NULL CHECK (row_count >= 0),
        duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
        PRIMARY KEY (run_id, seq),
        CHECK ((store = 'graph') = (template_id IS NOT NULL)),
        CHECK ((store = 'claims') = (collection IS NOT NULL))
    ) STRICT
    """,
    f"""
    CREATE TABLE coverage_cell (
        run_id TEXT NOT NULL CHECK ({_RUN_ID}),
        candidate_key TEXT NOT NULL CHECK (length(candidate_key) BETWEEN 1 AND 128
            AND candidate_key NOT GLOB '*[^A-Za-z0-9_.:\\-]*'),
        property_id TEXT NOT NULL CHECK (length(property_id) BETWEEN 1 AND 64
            AND property_id GLOB '[a-z]*' AND property_id NOT GLOB '*[^a-z0-9_]*'),
        source TEXT NOT NULL CHECK (source IN ({_COVERAGE_SOURCES_SQL})),
        state TEXT NOT NULL CHECK (state IN ({_COVERAGE_STATES_SQL})),
        reason_code TEXT CHECK (reason_code IS NULL OR reason_code IN ({_COVERAGE_REASONS_SQL})),
        PRIMARY KEY (run_id, candidate_key, property_id, source),
        CHECK ((state = 'covered') = (reason_code IS NULL))
    ) STRICT
    """,
    f"""
    CREATE TABLE snapshot_paper_member (
        snapshot_id TEXT NOT NULL CHECK ({_SHA256.format(column="snapshot_id")}),
        evidence_id TEXT NOT NULL CHECK (length(evidence_id) = 36
            AND substr(evidence_id, 1, 4) IN ('clm_', 'val_')
            AND substr(evidence_id, 5) NOT GLOB '*[^0-9a-f]*'),
        publication_id TEXT NOT NULL CHECK ({_PUBLICATION_ID}),
        content_hash TEXT NOT NULL CHECK ({_SHA256.format(column="content_hash")}),
        PRIMARY KEY (snapshot_id, evidence_id)
    ) STRICT
    """,
    f"""
    CREATE TABLE run_citation (
        run_id TEXT NOT NULL CHECK ({_RUN_ID}),
        publication_id TEXT NOT NULL CHECK ({_PUBLICATION_ID}),
        PRIMARY KEY (run_id, publication_id)
    ) STRICT
    """,
    "CREATE INDEX run_citation_publication ON run_citation (publication_id, run_id)",
)


def ensure_fusion_schema(database: Database) -> None:
    """Create the five fusion tables if this database has none (idempotent)."""
    database.apply_schema(FUSION_COMPONENT, FUSION_SCHEMA_VERSION, _DDL)
