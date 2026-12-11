# Fixture-manifest ids: the 32-character scan token boundary

Found while landing the shipped tool-definition fixtures (commit landing 2026-12-03).

The shipped-tree guard `martes/tests/unit/prompts/prompt_fixture_checks.py` (`scan`,
`LONG_TOKEN = [A-Za-z0-9_-]{32,}`) refuses **any** token of 32 or more characters in the
scanned fixture trees unless it is a digest keyed under `sha256` (manifest, prompt index) or
a sentence hash. `manifest.json` itself is scanned, so the *id* and *path* strings of every
new manifest entry must not contain a ≥32-character run of those characters.

The boundary case: `tool_definition_scholarly_search` is exactly 32 characters. The flat id
`contracts.research.tool_definition_scholarly_search` therefore failed
`test_prompts_fixture_checks.py` (two `manifest.json: unexplained long token` rows, id line
+ path line) while the sibling ids `…_web_search`/`…_fetch_page` (26-char runs) passed. The
failure gave no hint about ids; it reads like a leak scan, because it is one.

Resolution used: the `research` fragment's tool-definition entries use
dot-fragmented ids (`contracts.research.tool_definition.{name}`) and a subdirectory path
(`research/tool_definition/{name}.json`). Dot and slash break the token run, so any future
tool name is safe regardless of length. Do not "fix" this by widening the scan's allowed
set. The check is a check asset, and its blunt invariant (no unexplained long token)
is the point.

Related: any new fixture id should be checked with the LONG_TOKEN regex before landing:
`re.findall(r"[A-Za-z0-9_-]{32,}", id + path)`.

## The second scan: `evals/exclusion_v1/m2_exclusion_check.py` refuses a `url` object key anywhere

Same landing, same class. The eval-exclusion checker scans every shipped fixture's JSON and
refuses any object reachable under a fixture whose keys include `url`, `snippet` or
`extra_snippets` (or the `title`+`url` pair), the provider-record shapes eval runs must not
see. The scan is key-blind over "record bodies": a *tool definition* fixture whose model-facing
parameter is named `url` (the schema's key is the parameter name under pydantic-ai) trips it
exactly like a Brave result would.

The resolution: `fetch_page`'s model-facing parameter is `page_url`; the definition fixture
is regenerated from code and the manifest sha moved. Checks untouched (eval-side check asset).
Open doctrine question recorded in the step's own record: if the exclusion check's owner
(the prompt work) prefers exempting `contracts.research.tool_definition.*` payloads by fixture
class from the record-body scan, that is an eval-side edit in their domain. The parameter-name
fix is what this step could do without touching the check.

