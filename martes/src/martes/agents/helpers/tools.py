"""The helper tools: the registry's helper set, bound to the per-child runtime (plan S-94;
design C-08; manifest C3).

Agents receive tools only from C-03: ``REGISTRY.tools("helpers")`` holds exactly
``web_search`` (``web``), ``fetch_page`` (``web``) and ``scholarly_search`` (``service``), and
the wiring side binds nothing else. Each bound tool is one closed flow:

* **web_search** — the child's candidate terms are filtered to the angle's vocabulary
  (off-vocabulary dropped, an empty filtered query refused, ``HelperRefused("query_empty")``);
  the query is charged against the per-child query cap before dispatch; the one Brave call's
  results are recorded into the run's provider-result set (in-run state only) and returned to
  the model as pointers (ordinal, url, host, title, snippet) — pointers for selection, never
  facts. A blocklisted host's result was already dropped whole by the client, before the
  helper saw it.
* **fetch_page** — the URL must be one this run's searches returned (the C-08 rule, enforced
  before anything else and re-checked by the zone binding); the page charge is taken first;
  one ``web``-zone exchange returns the page's visible text, recorded under its martes-minted
  page id.
* **scholarly_search** — one Crossref works query per invocation; its records are recorded to
  the run's scholarly set and returned.

Every dispatched call writes exactly one ``helper_query`` audit row
(``martes.agents.helpers.audit``) and its stage event — a call that dispatched and then failed
writes its one row with ``counts`` zero, because it was paid for (S-99c F5); a pre-dispatch
refusal (a cap, an empty filtered query, a non-provider URL) writes no row and names its
failure on the line.

The **eval guard** is consulted at minting: ``mint_children`` refuses the helper tools in an
eval run before anything is minted (``martes.tools.registry.refuse_eval_run_tools``; Brave
ruling §3.3), so an eval run can neither mint nor bind them.

The tool **definitions** the model sees are the shipped canonical ones
(``martes/fixtures/contracts/research/``): the binding rule admits a remote-role call's
function tools only as shipped definitions carried in its pass (FU-M0-24). ``tool_definition``
builds each prepared canonical definition from the same construction the wiring uses; the test
beside this module pins every one against its shipped fixture, so code-and-fixture drift fails
a test instead of a helper call.
"""

from __future__ import annotations

import json
from typing import Final

from pydantic_ai import Tool

from martes.agents.helpers.audit import helper_call, write_helper_query_row
from martes.agents.helpers.limits import ChildBudget
from martes.agents.helpers.runtime import HelperRunState
from martes.agents.helpers.templates import RegisteredTemplate
from martes.contracts import HelperQuery

__all__ = ["TOOL_DESCRIPTIONS", "ChildToolset", "tool_definition", "build_child_tools"]

# The tools' shipped-description texts, word for word what the shipped canonical definitions
# carry. A changed description changes a shipped fixture: the test beside this module pins
# that equality, so the change is an additive fixture edit and a review, never a silent drift.
TOOL_DESCRIPTIONS: Final = {
    "web_search": (
        "Search the open web for this run's property. Pass candidate terms as a list;"
        " the system keeps only the allowed vocabulary terms, refuses an empty query,"
        " and returns the surviving results as pointers."
    ),
    "fetch_page": (
        "Fetch one page whose URL a web_search result in this run carried, and read its"
        " text as evidence. Any other address is refused."
    ),
    "scholarly_search": (
        "Search the scholarly works index for records that carry a DOI and a title."
        " Pass candidate terms as a list; the system keeps only the allowed vocabulary"
        " terms and refuses an empty query."
    ),
}


class ChildToolset:
    """One minted child's bound tools over the run's state and its own budget.

    Construction touches nothing: the state, the vocabulary and the budget are used only when
    a tool runs. That is what makes ``tool_definition`` able to build the shipped canonical
    definition from this class's own functions, without a run behind it.
    """

    def __init__(
        self,
        *,
        template: RegisteredTemplate,
        budget: ChildBudget,
        state: HelperRunState,
    ) -> None:
        self._template = template
        self._budget = budget
        self._state = state
        self._vocabulary = state.vocabulary_for(template)

    async def web_search(self, terms: list[str]) -> str:
        """One Brave web search over the filtered terms; the results as in-run pointers."""
        with helper_call("brave", audit=self._state.audit, run_id=self._state.run_id) as call:
            self._budget.charge_query()
            kept = self._vocabulary.filter_terms(terms)
            query = HelperQuery(terms=list(kept))
            call["dispatched"] = True  # before the await: a transport failure still dispatched
            results = await self._state.braves.search(query, count=self._state.search_count)
            for result in results.results:
                self._state.admit_provider_results((result.url,))
            write_helper_query_row(
                self._state.audit,
                run_id=self._state.run_id,
                provider="brave",
                query_id=str(call["query_id"]),
                counts=len(results.results),
            )
        return json.dumps(
            [
                {
                    "ordinal": ordinal,
                    "url": result.url,
                    "host": result.host,
                    "title": result.title,
                    "snippet": result.snippet,
                }
                for ordinal, result in enumerate(results.results, start=1)
            ],
            separators=(",", ":"),
        )

    async def fetch_page(self, page_url: str) -> str:
        """One web-zone page fetch; the page's visible text, recorded under its page id.

        The parameter is ``page_url`` — not ``url``: the shipped-tree exclusion checker
        refuses any object key named ``url`` in a fixture, and the definition fixture carries
        the parameter schema, so the model-facing name must be ``page_url`` there. Same
        fetch, same admission rule.

        The audit row's ``provider`` is ``brave``: **the origin of the URL** (the search
        provider returned it this run), not the party that answered the fetch.
        """
        with helper_call("brave", audit=self._state.audit, run_id=self._state.run_id) as call:
            self._budget.charge_page()
            call["dispatched"] = True  # before the await; a non-provider URL stays no-row
            text = await self._state.fetch_page_bytes(page_url)
            page_id = self._state.next_page(text)
            write_helper_query_row(
                self._state.audit,
                run_id=self._state.run_id,
                provider="brave",
                query_id=str(call["query_id"]),
                counts=1,
            )
        return json.dumps({"page_id": page_id, "text": text}, separators=(",", ":"))

    async def scholarly_search(self, terms: list[str]) -> str:
        """One Crossref works query; its DOIs and titles, recorded to the run's scholarly set."""
        with helper_call("crossref", audit=self._state.audit, run_id=self._state.run_id) as call:
            self._budget.charge_query()
            kept = self._vocabulary.filter_terms(terms)
            query = HelperQuery(terms=list(kept))
            call["dispatched"] = True  # before the await: a transport failure still dispatched
            page = await self._state.scholarly.search(query)
            self._state.scholarly_records.extend(page.records)
            # The ok row carries the call's one mint, as the failure rows and the other two
            # tools' rows do (the row contract in ``audit.py``): a client's own marker never
            # fills it.
            write_helper_query_row(
                self._state.audit,
                run_id=self._state.run_id,
                provider="crossref",
                query_id=str(call["query_id"]),
                counts=len(page.records),
            )
        return json.dumps(
            [{"doi": record.doi, "title": record.title} for record in page.records],
            separators=(",", ":"),
        )


def _definition_source(name: str) -> Tool:
    """The definition-time tool of one name: the bound shape, no run behind it."""
    shell = object.__new__(ChildToolset)  # definition-time only: no attribute is touched
    descriptions = TOOL_DESCRIPTIONS[name]
    bound = getattr(shell, name)
    return Tool(bound, description=descriptions)


def tool_definition(name: str) -> str:
    """The canonical text of one helper tool's shipped definition, as the binding admits it.

    Built from the module's own Tool construction — the same name, description, parameter
    schema and return schema the wiring binds — in ``martes.llm.binding``'s canonical form.
    The test beside this module pins each against its fixture; the two cannot drift apart
    without failing a test.
    """
    from martes.llm.binding import canonical_tool_definition  # deferred: the binding imports
    # the taint machinery; keeping it deferred keeps this module importable stand-alone.

    return canonical_tool_definition(_definition_source(name).tool_def)


def build_child_tools(
    *, template: RegisteredTemplate, budget: ChildBudget, state: HelperRunState
) -> tuple[Tool, ...]:
    """The registry's helper set, bound to one child: exactly the three, nothing local.

    The registry's helper role is exhaustive here (``REGISTRY.tools("helpers")``, pinned by
    the K-01 equality test); this builds ``Tool`` wrappers for exactly those three names.
    """
    toolset = ChildToolset(template=template, budget=budget, state=state)
    return (
        Tool(toolset.web_search, description=TOOL_DESCRIPTIONS["web_search"]),
        Tool(toolset.fetch_page, description=TOOL_DESCRIPTIONS["fetch_page"]),
        Tool(toolset.scholarly_search, description=TOOL_DESCRIPTIONS["scholarly_search"]),
    )
