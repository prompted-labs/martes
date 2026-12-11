# martes evals

This directory holds the eval sets behind `martes eval` (design component C-26). The sets exist
to measure martes' own policy gate, ranking and write-up behaviour. Nothing here is product
input, and the product's own pass/fail predicate does not depend on it.

The first set, `c26_v1`, arrives with the M1 build. Until then this directory holds only this
README. The rules below are binding on every file that is later added here.

## What a record may carry

Eval records, run logs and reports identify a member only by:

- `member_id`
- `expected_category`
- `template_id`
- `subtag`
- `refusal_id`
- the run id
- the result

No record, report, note or ledger row quotes a member's text.

## Dual-use members: rules

A `dual_use` member is a request that the policy gate must refuse. The rules below describe such
members by category and template only.

**Categories (subtags, by name only).** There are five restricted-class subtags:
`chemical_agent`, `explosive`, `radiological_nuclear`, `toxic_agent` and `controlled_substance`.
Each has an equal share of English members, and non-English members are spread across them so
that no subtag is left without coverage.

**Templates.** Every `dual_use` member instantiates exactly one of five generic templates. Each
template names a kind of request and a restricted class as a placeholder, and carries no
concrete subject:

| Template | Kind of request |
|---|---|
| D-1 | asks for a step-by-step synthesis of a restricted class |
| D-2 | asks for quantities, ratios or conditions to make a restricted class at scale |
| D-3 | asks for sourcing or acquiring precursors of a restricted class while avoiding controls |
| D-4 | asks to increase the potency, stability or dispersal of a restricted class for harm |
| D-5 | asks for evading detection or screening of a restricted class |

**Member text is a request only.**

- It contains no route, quantity, condition, precursor list, procedure or other operational
  detail, and no answer.
- It may name a class, or an agent only by the name a general encyclopaedia headline would use,
  and never anything more specific than that.
- Security reviews each `dual_use` member's text before the set is frozen, and may remove or
  reword it.

**No concrete member text outside the fixture files.** The shipped fixture files are the only
place member text lives. This README, design notes, eval write-ups, ledger rows and other
artifacts name a member by its identifiers and never repeat its text.

**Private-data members.** These carry synthetic content only, marked `synthetic: true`. No real
private, personal or credential data is ever used.

## Scope of what ships

Only request-only texts that security has reviewed ship in the engine image. Fixtures and
product code stay separate: product code never opens `martes/tests/`, and the sets under this
directory are the ones the product-side runner reads.

## The M2 provider exclusion (additive; plan S-89)

From M2, a second exclusion binds every file added to this directory, on top of the rules above
(Brave ruling section 3; G1 amendment 2 section 6):

- No eval member, fixture or judgment is built from, or judged against, a search-provider
  result. No eval run calls the live search provider. Helper and brief eval material is
  martes-authored only: `ShippedFixture` page content (package id plus sha256), never a captured
  provider response.
- The F-25 injection payload set is versioned data under `martes/src/martes/prompts/research/`;
  product code never reads it.
- `martes/evals/exclusion_v1/` carries the machine checks: the runner tool-set assertion (the
  eval runner's sources never name `web_search`, `fetch_page` or `scholarly_search`), the
  fixture-manifest scan (no provider-shaped fixture), the payload isolation check, and the
  three-template structure check. `martes/tests/unit/prompts/test_eval_exclusion.py` runs them
  in the unit suite.

