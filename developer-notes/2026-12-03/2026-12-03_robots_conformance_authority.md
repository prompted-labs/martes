# The robots conformance authority is the RFC, not the standard library

Date: 2026-12-03. Status: **correction of a withdrawn claim.** No product behaviour changed in
this note; it records which document a maintainer should believe and where the truth lives.

Run record: the M2 run record (not in version control; evidence only).

## What happened

The robots ruling verified the Python standard library against RFC 9309 on **CPython 3.14.7** and
recorded, in its § 1 note and again in its § 8 dependency posture, that the standard library was
the robots compliance authority:

> `urllib.robotparser` (stdlib) meets RFC 9309 for every case tested.

That sentence is **withdrawn**. The project's runtime is **CPython 3.12.11**, where
`urllib.robotparser` is a different and non-conformant parser: it percent-encodes the pattern, so
`*` and `$` become `%2A` and `%24`, and it matches with a bare `startswith`. A rule written with
either wildcard therefore does not match.

The correction is recorded beside the ruling, whose own bytes are unchanged: the robots policy
amendment (sha256 `4f83cfd8fda481c2ec007ced5fea6327a6f9b865082afb16623623beb2a9a127`). The ruling
is the robots policy (sha256
`bbe8d184159e67ca7648e5bc69252840952a48ad0b80fbc2809f46cd168c00ba`). The amendment's verdict on
its own ruling is **CORRECTED, not upheld**.

## What is true now

- **The conformance authority is RFC 9309 § 2.2.1 to § 2.2.3**, applied by the product's own robots
  module (`martes/src/martes/egress/robots.py`). The standard library is not the authority, on
  this runtime or on any other.
- The runtime is CPython **3.12.11**, pinned three ways: `martes/.python-version` (`3.12`),
  `martes/pyproject.toml` (`requires-python = ">=3.12"`) and
  `martes/deploy/engine/Dockerfile` (`python:3.12.15-slim-bookworm` by digest).
- **Before commit `a29e413` the product did not implement those three sections itself.** At
  `a7f69d4` the shipped module delegated parsing and matching to the standard library, and the
  amendment's three findings were open against it: **S-1** (§ 2.2.3 wildcards inert, so a
  disallowed path is fetched), **S-2** (§ 2.2.1 group merging dropped) and **S-3** (the code read
  undocumented `urllib.robotparser` internals, whose shape differs across CPython versions, so the
  same code could fail open on a different interpreter). The run record marks that step closed for
  its branch table and rate budget and **defective on rule matching**.
- **Commit `a29e413` is the fix.** Two later commits touch `robots.py` and both are
  **docstring-only**: `d737412` puts the amendment's sha inline beside the amendment's path, and
  `a3600d9` puts the plan delta note's path and sha beside the amendment's, so a maintainer who
  opens the file finds both records named. This step measured that claim rather than took it: the
  four commits' `robots.py` parses to the **same AST** once docstrings are stripped, so no
  executable line moved across the chain. The module now parses `robots.txt` into the repository's
  own group structure and implements § 2.2.1, § 2.2.2 and § 2.2.3 over it, and no standard-library
  parser remains in the decision path (`robots.py` imports no `urllib.robotparser`). Measured
  against `robots.py` at sha `b40948f1…`, the bytes that commit `a3600d9` left and later commits
  did not change, with `martes/.venv/bin/python`:

  | Fixture | RFC 9309 | Measured |
  |---|---|---|
  | `Disallow: /plop` + `Allow: /plop/gruik`, target `/plop/gruik` | allow (§ 2.2.2 longest match) | allowed |
  | `Disallow: /x` + `Allow: /x`, target `/x` | allow (§ 2.2.2, tie admits) | allowed |
  | `Disallow: /*.pdf`, target `/a.pdf` | refuse (§ 2.2.3) | refused |
  | `Disallow: /private/*`, target `/private/x` | refuse (§ 2.2.3) | refused |
  | `Disallow: *.gif$`, target `/a.gif` | refuse (§ 5.1 example) | refused |
  | two groups both naming `martes` | combine (§ 2.2.1) | combined; a path disallowed by either is refused |
  | `user-agent: *` alongside a `martes` group | `*` is a **fallback**, not merged (§ 2.2.1) | the `*` group's rules did not apply |
  | `user-agent: MARTES` | token match is case-insensitive (§ 2.2.1) | matched and refused |
  | `Disallow: /` alone, target `/x` | refuse | refused |

  The module's own `49`-test suite passes at that commit; re-run by this step against sha
  `b40948f1…`, `49 passed`.

  **These measurements are evidence, not the verdict.** The measurements above are this step's
  own, taken against the bytes it cites. **The closing verdict belongs to the independent closing
  verification**, on its own fresh round against the HEAD it checks. A green suite in the same tree
  is not the same instrument, and the implementer's own green is evidence too. This note records
  what was measured and against which bytes. It does not clear the finding, and nothing in it
  should be read as clearing it.

  **A note on the `*` group**, because it is easy to get backwards: RFC 9309 § 2.2.1 makes `*` a
  fallback that applies *only when no group names the product token*. It is not merged with a
  token group. A conformance fixture that expects the two to merge tests the wrong thing, because the
  implementation is right to keep them apart.

- **The decision no longer depends on the interpreter.** The amendment's § 5 verification demand,
  run the conformance matrix on every interpreter the project permits, was met: 32 cases (26 rule
  verdicts, 5 crawl-delay, 1 path-normalisation) driven through the **real** shipped
  `RobotsDecision`, no replica, on CPython 3.12.11, 3.13.7 and 3.14.7, all three `PASS=32 FAIL=0`.
  Re-run by this step on the same three interpreters with the same result. The loader disclosure
  matters and is not glossed: 3.12.11 is the project's own `.venv`; 3.13.7 and 3.14.7 are isolated
  `/tmp` venvs built offline from the uv cache, because `pydantic-core` has no cp313/cp314 wheel
  cached here, so the package aggregators and the audit aggregator are bypassed (the real
  `audit/kinds.HostField` is carried) and `martes.egress.endpoints`, the one pydantic-tainted
  module in the closure, is an inert stub. No shimmed name is used by the matrix path; every
  verdict is computed by the shipped parse and selection code. The evidence is the checks file
  held in the run record.

## Why a maintainer should care

A withdrawn provenance claim left standing in a document is how a later reader concludes the
product relies on a library it does not, or worse that a conformance guarantee exists that the
code does not provide. Both errors are live on this topic: the ruling's stdlib sentence overstates
what the standard library does, and the module docstring at `a7f69d4` repeated it ("the stdlib's
parser itself -- line parsing, percent-encoding, group matching -- stays the unchanged authority").

Read the amendment, not the ruling's § 8, when the question is who decides a robots rule. The
ruling's substantive rules (the branch table, the fail-closed default, the storage prohibitions,
the crawl-delay cap, the machine-scoped budget, the reason codes) are **not** withdrawn and are
unchanged.

## Where the correction was applied

- `martes/src/martes/egress/policy/README.md`: a new **"Robots conformance"** subsection under
  the `zones.json` section. It says the `robots` flag is honoured on every fetch and every
  redirect hop and that **martes's own robots module decides the rule**, applying RFC 9309
  § 2.2.1 to § 2.2.3 over a parse of its own with no standard-library parser in the decision path;
  that the Python standard library is **not** the compliance authority on this runtime; and it
  cites **both** records by sha: the robots policy amendment, which withdraws the ruling's
  sentence, and the plan delta note, which withdraws the plan constraint the sentence rested on.
  It also points at that note's own erratum, which corrects a citation claim the note made about
  itself. It also states plainly that **the dependency surface got smaller, not larger**: no
  third-party parser was introduced, the standard library's parser is not relied on, and `httpx2`
  stays the only transport.
- `martes/src/martes/egress/robots.py`: the module docstring that repeated the withdrawn claim
  ("the stdlib's parser itself … stays the unchanged authority") was owned by step `S-92a`, which
  rewrites that file's parsing path, so it was reported to that step rather than edited here.
  **Closed by `S-92a`**: the committed docstring now says the document is parsed into the module's
  own group structure with § 2.2.1 to § 2.2.3 implemented over it, that the standard-library parser
  is out of the decision path and is not RFC 9309 conformant on the runtime, and it cites the robots policy
  amendment by sha, with the plan delta note's sha beside it.
- `developer-notes/`: this note, and the index entry beside it.
- The run's step records: the implementation summary and its before-and-after diff note each
  carry a dated correction banner at the top, so a reader of either knows the step's conformance
  premise was withdrawn without the record of what the step actually did being rewritten.

## The dependency surface got smaller, not larger

The withdrawn sentence cost nothing. The plan's constraint **A7** ("no new dependency") was
written on the assumption that the standard library would be the parser; its *conclusion* survives
and is now stronger, because the product brings **no parser dependency at all**: its own parse,
no third-party package, and `httpx2` still the only transport.

The frozen plan's bytes are unchanged. The constraint is read through the plan delta note
(sha256 `2e78588d…`), whose replacement reading is: *no third-party
parser is introduced; robots conformance is implemented in-product over the parser's own group
structure; the standard library's parser is not relied on and is not the compliance authority on
the pinned runtime; `httpx2` stays the only transport; any future third-party parser would be a
recorded dependency change, not a silent swap.* The plan's sha stays pinned and correct, because the sha
names the bytes, and the bytes are unchanged. `FU-M2-03` closes against that note.

The delta note carries an erratum beside it, and the erratum changes **none** of the above: it
corrects a citation claim the note made about where the note was cited, and it states explicitly
that the note's substance (A7's clause withdrawn, its conclusion kept and strengthened, the plan's
bytes and the two schema pins untouched) stands.

## Commands run

All from the repository root, `martes/.venv/bin/python` unless stated.

| Command | Result |
|---|---|
| `martes/.venv/bin/python -V` | `Python 3.12.11` |
| `martes/.venv/bin/python -c "import urllib.robotparser as rp; p=rp.RobotFileParser(); p.parse(['User-agent: *','Disallow: /*.pdf','Disallow: /private/*']); print(p.can_fetch('martes','http://x/a.pdf'), p.can_fetch('martes','http://x/private/x'))"` | `True True`, both wildcard rules inert, so the paths would be **allowed** |
| `shasum -a 256` of the robots policy in the run record | `bbe8d184159e67ca7648e5bc69252840952a48ad0b80fbc2809f46cd168c00ba` |
| `shasum -a 256` of the robots policy amendment in the run record | `4f83cfd8fda481c2ec007ced5fea6327a6f9b865082afb16623623beb2a9a127` |
| `shasum -a 256 martes/src/martes/egress/robots.py` | `d9de0101b7f2f9289ff6eb795c0210a8a01174a6ebb75f2efd050117b705d1fa`, the same sha the amendment cites, so at commit `a7f69d4` the file had not changed since the ruling was corrected |
| `shasum -a 256` + import grep on `robots.py` at commit `d737412` | sha `89fa2987ac702a997bcc32db792f77069306ba231e60898470a9a75187cd2ede`; **no `urllib.robotparser` import**, so the standard-library parser is out of the decision path |
| `git show <commit>:martes/src/martes/egress/robots.py \| shasum -a 256` | sha `b40948f15566d75f872fa04f14a1ed51e027bd2f2ad35acff9bb84db0911bf29`, pulled from git and not quoted from another agent's report. The same sha at `a3600d9` and at the later `S-93` commits, so the module's bytes were stable while this note was written |
| AST comparison of `robots.py` at `a29e413`, `d737412`, `a3600d9` and HEAD, docstrings stripped | the **same AST sha** (`9ed4ba95f757d6bcdb85d362…`) at all four. The two later commits moved **no executable line**, only docstring text |
| `martes/.venv/bin/python -m pytest tests/unit/egress/test_robots.py -q` against sha `b40948f1…` | `49 passed` |
| RFC 9309 § 2.2.1 to § 2.2.3 fixtures driven through the shipped `_rfc_allowed` against sha `b40948f1…` (12 cases, see the table above) | all 12 as the RFC requires |
| The conformance matrix, re-run by this step on CPython 3.12.11, 3.13.7 and 3.14.7 against sha `b40948f1…` | `PASS=32 FAIL=0` on each of the three interpreters, identical verdicts, so the decision does not depend on the interpreter |
| `shasum -a 256` of the plan delta note in the run record | `2e78588d96b9c7748929619a6fa411c78c4a1f0328c9a94107c240bff52e3b28`, the delta note that withdraws the plan's A7 premise |

## Verification

- Re-measured the standard library's wildcard behaviour on the pinned runtime; the measurement
  above reproduces the amendment's S-1 finding on this machine.
- Grepped every tracked file for `robotparser`, `RFC 9309`, `robots`, `stdlib` and
  `standard library`. The only remaining occurrences of the withdrawn claim in the tree are in
  **this note**, where it is quoted as the thing being withdrawn; the `robots.py` module docstring
  that repeated it has been corrected.
- Checked the deployment and admin documents (`martes/deploy/host/README.md`,
  `martes/docs/admin.md`) and the top-level README: none of them mentions robots, the standard
  library or RFC 9309, so none of them repeated the claim and none needed an edit.

## Follow-ups

- **Closed.** The frozen plan carried the withdrawn premise in its A7 constraint
  (`urllib.robotparser (stdlib) meets the robots ruling's tested cases`) and in the step that
  parses robots files ("parse with `urllib.robotparser`"); its sha is pinned in two shipped files
  (`martes/src/martes/obs/schema/retention.json` and `martes/src/martes/obs/schema/m2_events.json`),
  so it must not be edited in place. Registered as `FU-M2-03`; the plan delta note (sha256
  `2e78588d…`) withdraws the false clause, keeps and strengthens the constraint's conclusion, and
  extends the correction to the step sentence. The run lead closed the row against that note.
  **No schema pin moves and no observability step is needed.** The plan's bytes and sha are
  unchanged, so the sha stays correct.
- **Carried elsewhere, not here.** `FU-M2-04` records the security amendment's § 9 Fix 2 (a
  startup interpreter assertion, or a `requires-python` narrowing) as having no owner and no step.
  It is defence-in-depth against a *future* re-introduction of a parser into the decision path,
  not a defect in the shipped tree, and it is the security review's ruling to make. Nothing in this
  note depends on it.

## References

- the robots policy in the run record: the ruling, bytes unchanged.
- the robots policy amendment in the run record (sha256 `4f83cfd8…`): the correction, carrying the
  runtime fact, findings S-1 to S-5, and the § 9 fix list.
- the plan delta note in the run record (sha256 `2e78588d…`): A7's false clause withdrawn, the
  constraint's conclusion kept and strengthened, the step sentence included. The frozen plan's
  bytes are unchanged.
- the erratum beside that note: it corrects a citation claim the note made about itself. **Cited by
  description, deliberately not by sha.** It is a live record rather than a frozen input, and its
  content moved more than once during the run as further corrections landed, so any sha quoted here
  would go stale. The erratum's own sha history is in the run record, where a moving record's shas
  belong. The delta note it corrects stays byte-unchanged at `2e78588d…`.
- the checks file in the run record: red-before on the shipped code, green-after, and the
  interpreter matrix with its loader disclosure.
- the run record itself: the close amendment and the dispatch.
- `martes/src/martes/egress/robots.py`: the robots decision module.
- `martes/src/martes/egress/policy/README.md`: the shipped egress policy document.
