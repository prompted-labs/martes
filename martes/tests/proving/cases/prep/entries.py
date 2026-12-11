"""The catalog entries of the M1 preparation cases, criterion verbatim.

The criterion text is the S-54, S-55 and S-56 step text and the change record (markdown emphasis
dropped); each live test's docstring carries the same text (``test_prep_case_catalog`` checks it).

Ids: ``S-54.preread`` and ``PT-11.a.reach`` (S-54), ``S-55.devmode`` (S-55) and
``S-56.pinevidence`` (S-56).
"""

from __future__ import annotations

from typing import Final

from proving.cases.catalog import CaseSpec

__all__ = ["PREP_SPECS"]

PREREAD: Final = (
    "Record the tags (digests against `pulls/pins.md`, remote fields, name form), `/api/show` "
    "(`thinking.values`, licence, build, capabilities) and the daemon version. If the version is "
    "not 0.40.19, route FU-M0-35. Record the daemon log level or debug state if S-30 item 9 found "
    'it observable; otherwise "not observable" (ADV-3). T-min recorded per model; digests match '
    "the pins; the version is recorded; the reach result is recorded; zero chat or embed bytes; "
    "L1 to L15 hold."
)

REACH: Final = (
    "PT-11 (a): these reads succeeding from the container, while L3 shows a loopback-only host "
    "listener, is the reach result. A failure stops the lane and routes to the review as a design "
    "re-entry (NQ-6b). It is never fixed by widening the bind."
)

DEVMODE: Final = (
    "Dev/gate hygiene. The development set is authored first, separately, and is the only "
    "material prompt iteration may use. "
    "A round runs the S-53a development-mode case on the prompt owner's committed prompt sha. "
    "Each round record also reports the early-warning figures (V3-5): dev-split admits per "
    "zero-admit stratum, and the dev-split false-refusal rate over dev allow members. The 7 "
    "pinned requests are gate members and never run here. "
    "Gate members are never run or read. No gate member is scored; zero cloud calls."
)

PINEVIDENCE: Final = (
    # The S-56 step text as revised (the plan record, C-3 Route A): the case runs
    # in a keyed engine one-off, the report is relayed key-free, and the old "No engine and no
    # ranker" clause is re-read as "no engine service is started; the ranker does not run".
    "Run the S-53a case inside a keyed engine one-off (`docker compose run engine`; C-3 Route A, "
    "the change record). The Materials Project key is supplied to the engine container only by "
    "compose `env_file` from `MARTES_SECRETS_FILE`; the review's shell never holds it, and the "
    "file is never opened. Fetch the 7 pinned requests' candidate spaces from Materials Project "
    "and every listed OPTIMADE provider. Record normalised values, retrieval times, database "
    "versions and source URLs. No engine service is started and the ranker does not run. "
    "It builds no daemon transport, and its bootstrap makes no `GET /api/tags`; the case asserts "
    "the daemon-zone counters are 0. "
    "Every value carries source, time and database version; the daemon-zone counter is 0 and no "
    "`/api/tags` call is logged; no raw body is stored; the report is key-free by construction "
    "(the count-only check replaces any field carrying the key before it is written); the "
    "count-only credential scan of the run record finds zero keys; the record states the execution "
    "context: the engine one-off container."
)

_TESTS: Final = "tests/proving/cases/prep/test_live_prep.py::"

PREP_SPECS: Final[tuple[CaseSpec, ...]] = (
    CaseSpec(
        "S-54.preread",
        ("S-54",),
        "(PT-10 pre-read; FU-M0-35; ADV-3); S-53a",
        PREREAD,
        _TESTS + "test_s54_preread_records",
        kind="precheck",
    ),
    CaseSpec(
        "PT-11.a.reach",
        ("S-54",),
        "(PT-11 (a) reach limb; NQ-6b); S-53a",
        REACH,
        _TESTS + "test_pt11_a_reach_from_the_container",
    ),
    CaseSpec(
        "S-55.devmode",
        ("S-55",),
        "the change record § 6 rule 6; (rounds, V3-5); S-53a",
        DEVMODE,
        _TESTS + "test_s55_development_round",
        kind="control",
    ),
    CaseSpec(
        "S-56.pinevidence",
        ("S-56",),
        "(MF-13); the change record § 6 rule 4; S-53a",
        PINEVIDENCE,
        _TESTS + "test_s56_pin_evidence_fetch",
        kind="control",
    ),
)
