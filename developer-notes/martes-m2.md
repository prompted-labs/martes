# martes M2: maintainer note (research acquisition and ingest)

Date: 2026-12-05 (UTC). Status: **evidence synthesis for the M2 docs; no closure claimed.** Every
live row behind this note is **UNCREDITED** under a recorded decision: M1's closure is not met, so no live run credits a
DoD bullet. The README states what shipped and what remains; it does not claim M2 closure.

Run record: the M2 run record (not in version control; evidence only). Each claim below cites the
record it came from.

## Context

One step owned the M2 documentation step: the README's M2 surface and this note. The README was still
M0 text and stated that `ingest` was absent. The step adds the six items the plan names (D6 doc
limbs plus the ingest path), and it changes no product or test file.

Inputs read for this note, all under the run record:

- the D6 audit and containment checks (sha `f37085b3…`): the three doc limbs recorded as
  `pending_docs`, with the re-check assigned to a later review.
- the four `ingest` legs (sha `e3d4286a…`): acquired, arXiv policy refusal, `abstract_only`, forced
  blocklist refusal.
- the research run (sha `f2ab2df6…`): the provider-fault and auth legs.
- the spend record: the forced cap crossing (F2, F8).
- the arXiv route facts: the `Crawl-delay: 15` refusal and pacing.
- the robots policy and the Brave Search terms conformance read: the robots posture and the arXiv
  terms of use.

A later delta (2026-12-05) adds the three under-disclosures named by the security review to the
README and this note; it changes no other claim. Sources: the security review §4 and the change
record §3b.

## What M2 adds

- **`martes ingest --doi DOI`**. One DOI per run, parsed before the configuration loads. The DOI
  is the run's whole input. The path verifies (Crossref/OpenAlex), resolves an OA location
  (Unpaywall, OpenAlex, arXiv), fetches only a resolver-returned location through the `acquire`
  zone, stores the PDF in CAS, and writes one inbox row. Its contact address is sent to
  **Crossref** (the `?mailto=` query parameter on every request and the User-Agent's `mailto:`)
  and to **Unpaywall** (the `?email=` parameter); both are `service`-zone requests, never a
  `web`/`acquire` header, and `ingest` refuses `credential_absent` when the address is unset.
  `abstract_only` and a policy refusal are the two non-acquired terminal states. Source: seam
  manifest row B2; the security review §4.
- **The research stage**. Helpers search the web through Brave and write typed briefs. It is an
  internal stage, not a CLI command; `ingest` does not call the search provider.
- **`web` and `acquire` zones**. Both apply `robots.txt`, the host blocklist and a per-hop
  redirect check. The `service` zone keeps the fixed-host provider calls.
- **arXiv pacing**. A service-keyed budget (`export.arxiv.org` + `arxiv.org`), ≥ 3.0 s
  completion to start, one request in flight, state in a lock-guarded file under the 0700 data dir.
- **`martes.result/2`** for research and ingest runs, and **`runs` v2** (adds `ingest` to `mode`).

## Decisions recorded

- **Brave Search is the M2 provider**, pinned as `search.provider = brave` and `search.api_version
  = v1`; the endpoint is `GET https://api.search.brave.com/res/v1/web/search`, keyed by
  `MARTES_SEARCH_KEY` in `X-Subscription-Token`. A provider or version change is a seam decision,
  not a config edit. Source: `martes/src/martes/config/keys.py`; `martes/src/martes/egress/services.py`.
- **Provider results are not retained.** A `url`, `title`, `snippet` or `extra_snippets` lives in
  process memory and the helper's in-flight context only. Source: the Brave Search terms
  conformance read §§1 to 2; the D6 audit §5.4.
- **The eval exclusion holds at M2.** No eval member is built from or judged against provider
  results, and no eval run calls the live provider. Source: the Brave Search terms conformance
  read §3.
- **arXiv e-print storage is the permitted case; serving and redistribution are not.** Source:
  the intent record D6; the phase pack §4d; the robots policy §3.
- **Fresh M2 data dirs; no migration.** `runs` v2 refuses a pre-M2 data dir with `SchemaMismatch`;
  building a migration is out of scope. Source: the plan A5; `martes/src/martes/state/runs.py`.

## Residuals disclosed

- **The `summary_text` paraphrase residual.** The brief prompt must write from fetched page content
  or evidence ids, never from snippet text. Byte scans catch copied text, not a paraphrase. This is
  a verified mechanical limit, disclosed and never claimed as proof. Source:
  the Brave Search terms conformance read §7 R1.
- **Freshness of the Brave terms analysis.** This conformance read expires **2026-12-10**; re-read
  the terms page and confirm `Last updated: 1 Sep 2026` before any credit-bearing search call.
  Source: the Brave Search terms conformance read §5; seam row B1.
- **Across-machine arXiv compliance is unenforceable.** The ToU counts every machine the operator
  controls; martes enforces the interval per machine across processes and cannot see another host.
  Two instances on different machines against arXiv concurrently breach the ToU and are the
  operator's to avoid. Source: the robots policy §3 item 5; the change record §2.4.
- **The cross-process pacing limb is offline only.** The live daemon is one process; F-48 limb (g)
  covers two processes sharing one state file. Source: the ingest-legs record §3.1, §13.
- **OpenAlex credits are not metered against the daily budget (S-99e-F2).** `spend_used.openalex_usd`
  is a constant `0.0`; the product renders no credit counter. Not a D5 failure at this volume.
  Source: the spend record §1.5.
- **A failing helper child's tokens are paid but not metered (F8).** `spend_used` may not be
  claimed as an accurate total on a run whose child raises. On D2 r4 the main leg paid
  **$0.055578** and the fault leg **$0.003545** that the meter did not count (the spend record
  §5), so the **$2.00/run cap** bounds **metered** spend, not paid spend, while F8 stands; the
  README's exit-7 row says so. Tracked as FU-M2-23. Source: the research-run record §3, §4b and the
  spend record §5.
- **A refused brief's reason is not persisted.** The brief-quality evidence cannot say why a brief
  was refused. Tracked as FU-M2-24. Source: the research-run record §4d.
- **The D2 run's own master result was not persisted** (byte length only), so the audit scanned the
  result contract, the assembly path and four live D1 `/2` documents instead. Source: the D6 audit
  §5.4, §7.
- **The robots refusal rate is unmeasured.** The posture trades some acquisitions for a defensible
  access rule; a high refusal share is a user decision, not a quiet relaxation. Source: the robots
  policy §9.

## The six documentation items, and where each lives

| # | Item | README location |
|---|---|---|
| 1 | arXiv redistribution note: CAS storage is the permitted retrieve/store/use case; serving or redistributing CAS content is not | "arXiv: what may be stored, and the cross-machine limit" |
| 2 | Across-machine arXiv residual: the ToU counts every machine the operator controls; per-machine across processes; two machines concurrently are the operator's to avoid | Same section |
| 3 | Unpaywall/OpenAlex same-data disclosure, one line | "Resolvers: Unpaywall and OpenAlex are the same data" |
| 4 | Brave Search: placeholder key name, endpoint/version, robots posture, `summary_text` paraphrase residual | "Search provider: Brave Search, and its terms" |
| 5 | `ingest --doi` path and exit codes (policy-refused exit 6), fresh M2 data dir (runs v2, no migration), eval exclusion | "Ingest one DOI", "Evals do not use provider results", "Exit codes" |
| 6 | This synthesis plus the `index.md` line | This file |

## Commands run

Docs-only; no product or test file was touched. The tree was not re-measured beyond the CLI reads:

| Purpose | Command | Result |
|---|---|---|
| Shipped command list | `PYTHONPATH=src .venv/bin/martes --help` | `audit verify, config show, doctor, eval, ingest, triage`; options `doctor --strict`, `ingest --doi`, the triage flags. Exit 0. |
| Per-command help | `PYTHONPATH=src .venv/bin/martes ingest --help` | Refused: `argument_unknown`, `ConfigInvalid`, exit 6. There is no per-command help; the README says so. |
| Error mapping (the `SchemaMismatch` discrepancy) | `.venv/bin/python -c "from martes.cli.exit_codes import exit_code_for; from martes.state.errors import SchemaMismatch; print(exit_code_for(SchemaMismatch('runs')))"` | `70` (see below). |

## Verification

- The README's run path matches the shipped CLI: `ingest --doi` is the only `ingest` option, and the
  command list is exactly the one `martes --help` prints.
- No secret is in the README or this note: only variable names and placeholders appear. The
  contact address, search key, OpenAlex key and MP key are named, never valued.
- No closure is claimed: both files say M2 is uncredited and closure is the closure review's call.
- The six items are present in the README (table above); the three D6 limbs the audit recorded as
  `pending_docs` are written, and their re-check remains with the later review.
- The three delta-26 disclosures are present in both files: the contact egress, the Brave expiry
  and the metered-only cap; the step's grep output records the before/after counts.
- **Not validated directly:** the `SchemaMismatch` exit code end-to-end (no pre-M2 data dir was
  built; only the mapper was called); the cross-process pacing (offline F-48 (g)); the paraphrase
  residual (a byte scan cannot see it); and the D2 master result (not persisted). Each is tied to
  the source record above.

## Resolved: `SchemaMismatch` exit code

The plan A5 and the `runs.py` docstring said a pre-M2 data dir was refused with **exit 6**
(`SchemaMismatch`). Both were wrong about the code. The shipped generic mapper returns **70** for
`SchemaMismatch`: it is a `StateError` with no entry in `NAMED_ERROR_EXIT_CODES`, and the direct
call above returns `70`. The M3 state migration added a separate named refusal,
`StateMigrationRefused`, at exit **6**. That name, not `SchemaMismatch`, carries 6.

The lane `2026-12-11_m2-gap-closure` resolved the discrepancy at 70. `runs.py:13` now states
`(exit 70)`. The pinning test `test_schema_mismatch_is_untouched_at_seventy` stays unmodified, and
the mapper is unchanged. The README states 70 for the generic path and 6 for the named migration
refusal. The M2 plan's three exit-6 sentences (`:62`, `:241`, `:537`) are superseded by the lane's
delta note, `artifacts/runs/2026-12-11_m2-gap-closure/D5_exit_code_delta_note.md` (116 L,
sha256 `1910c44f537bed1f00a00c2b760aa5980458698ce24a66f8feceabb92e594bae`). The frozen plan is not
edited. The refusal was never exercised live because every M2 unit used a fresh data dir.

## Follow-ups

No new follow-up ID was opened by this step. The material carried items already have registry IDs:

| ID | Status | Item | Owner/next |
|---|---|---|---|
| FU-M2-23 | OPEN | A failing helper child's tokens are paid but not metered (F8) | the implementation (fix round) + the verification |
| FU-M2-24 | OPEN | A refused brief's reason is not persisted | the observability work (vocabulary) + the implementation |
| FU-M2-26 | resolved here; the registry row closes at this lane's S8 | The `SchemaMismatch` exit-code discrepancy (above), corrected at 70 | the lane's D5 delta note |
| none | pending | The three D6 doc limbs re-check | the later review |

## References

- the D6 audit and containment checks (sha `f37085b3…`)
- the four `ingest` legs (sha `e3d4286a…`)
- the research run (sha `f2ab2df6…`)
- the spend record
- the arXiv route facts
- the robots policy
- the Brave Search terms conformance read
- the plan (A5, A6)
- the follow-ups registry (FU-M2-23, FU-M2-24)
