# The M2 provider exclusion (eval side)

This directory carries the eval-side assets of M2's provider-result exclusion (Brave ruling
section 3; G1 amendment 2 section 6; plan step S-89). Nothing here is product input, and no file
here is read by product code.

The exclusion it enforces, file by file:

- **No eval member, fixture or judgment is built from, or judged against, provider results.** The
  `m2_exclusion_check.py` script's `fixtures` category scans the shipped fixture payloads and
  every manifest under `martes/evals/` for a provider-result shape (a `snippet` or
  `extra_snippets` key, a `url` key, or a `title`-with-`url` pair) and fails on one.
- **No eval run calls the live search provider at M2.** The script's `run_tools` category is the
  runner tool-set assertion: the eval runner's own sources never name `web_search`,
  `fetch_page` or `scholarly_search`, so the runner cannot mint a run that reaches the search
  provider. The C-03 tool-registry refusal of those tools inside eval runs is the C-08 build
  step's own test; this is the runner-side half, kept here so the runner-side assertion is an
  eval asset rather than product code.
- **Helper and brief eval material is martes-authored only.** The F-25 injection payload set
  (`martes/src/martes/prompts/research/injection_payloads.json`) is provenance-marked in the file
  itself; the `payload` category asserts it is versioned data, is not registered as a shipped
  fixture, and is named by no product module, so nothing in
  the product can read it. Any future helper/brief eval member uses `ShippedFixture` page
  content (package id plus sha256), never a captured provider response -- including any
  F-26-style brief-injection fixture.
- **The three angle templates are martes-written.** The `templates` category asserts exactly
  three registered templates under `martes/src/martes/prompts/research/angles/`, each carrying
  its registered sections and input format, and no file under `research/` naming a search
  provider or endpoint. No Brave response, snippet, title or result list appears in any template
  as an example, few-shot item or expected output: the templates are authored from
  martes-written text only, and this check keeps a provider name from entering after authorship.

## Running

    python3 martes/evals/exclusion_v1/m2_exclusion_check.py

Exit 0 when every category is clean, 1 otherwise. The unit gate runs the same check as
`martes/tests/unit/prompts/test_eval_exclusion.py`.
