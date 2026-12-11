"""The robots decision behind the ``web``/``acquire`` zones' ``robots`` hook (plan S-92).

This module implements the branch table of the robots decision
(the security record, § 1) **exactly**, and fail closed (§ 5): an outcome the
table does not resolve is a refusal, never a proceed.

* ``RobotsDecision`` -- one decision per run, handed to ``WebZone``/``AcquireZone`` as the
  ``robots`` hook. The transport awaits it before every target request on every hop; a
  refusal it raises (``EgressRefused`` with ``zone=fetch.zone``) is recorded once by the
  transport as the hop's ``egress_denied`` row. Every unrecorded failure of the derived
  ``RobotsFetch`` (a zone refusal, a network failure, a wait past the caller's cap) is mapped
  here to the ruling's reason code and replaced -- the hook's refusal is the only one
  recorded (the S-91 seam contract).
* The ``/robots.txt`` request is the implicitly allowed target and is never itself
  robots-gated (RFC 9309 § 2.2.2). The transport refuses a ``/robots.txt`` *target* URL
  before the hook ever sees it.
* The derived fetch carries no request text and no user data; the transport's
  ``_agent_headers`` puts ``MARTES_USER_AGENT`` (product token ``martes``, no contact
  address -- a credential-canary class) and nothing credential-shaped on the wire.

**Rule matching.** The document is parsed into this module's own group structure and the
RFC 9309 selection is implemented over it: § 2.2.1 group selection (every group whose
``User-agent`` token matches the product token ``martes`` is combined; a ``*`` group
governs only when no group names the token, and all ``*`` groups together in that case);
§ 2.2.2 rule selection (the most specific -- longest -- matching rule wins, a tie admits,
an empty ``Disallow`` value allows all); § 2.2.3 matching (``*`` any sequence and ``$``
end anchor, identified on the pattern **as the publisher wrote it**; rule and URL are
then normalised to the one canonical comparison form -- every octet decoded and
re-quoted until only the unreserved set and ``/`` are literal, ``?`` structural on both
sides -- so an encoding difference between them is not a channel). The
standard-library parser is out of this decision path: on the
runtime's Python (3.12) it is not RFC 9309 conformant -- both wildcard characters are
inert and matching groups are not combined -- and its internal group shape changed in
CPython 3.14 in a way the earlier correction layer could read fail-open -- the records
are the plan change that withdraws the earlier stdlib-parser premise (the run record,
sha256
``2e78588d96b9c7748929619a6fa411c78c4a1f0328c9a94107c240bff52e3b28``) and the security
change (sha256
``4f83cfd8fda481c2ec007ced5fea6327a6f9b865082afb16623623beb2a9a127``), whose findings
this implements per its § 9 Fix 1. No group or rule the parser cannot
place exists by construction (every group and every rule the selection reads was placed by
it), and an untranslatable rule is represented explicitly -- it matches anything and never
admits, so a rule that fails to parse cannot become a permission. Paths are matched
case-sensitive (§ 2.2.2).

**What may never survive a decision** (ruling § 4): no robots body, no matched rule text (a
rule *is* a URL path), no URL path in a log or row. A refusal is recorded by the transport as
the closed C-22 row (``zone``, ``host_or_endpoint_id``, ``reason_code``); the one ``info``
line this module writes (``robots_no_rules``) carries an ``endpoint_id`` and nothing else.
The decision is never persisted and never fed to an LLM.

**Caching** (ruling § 1): in memory, per run, per ``(scheme, host, port)``, positive and
negative results cached, never written to disk, CAS or the data dir. The per-path disallow
verdict is *not* host-cached -- it is decided per request against the cached document, so two
paths on one host may decide differently.

**Crawl-delay** (ruling § 1): ``N ≤ 10 s`` on the applicable group spaces that host's request
starts for the rest of the run; a value above the cap, an unparseable value, or a group
carrying more than one value (a delay the policy cannot determine) refuses the fetch -- never
a sleep without bound. The zone's per-host rate limiter already spaces every host at least
one second apart.

**Machine budgets** (ruling § 3; amendment 1 § 2.4). For a host under a
``MachineRateBudget`` (the shipped one: ``arxiv``, both hosts, three seconds, one in flight)
the decision draws that budget: the derived robots fetch is one admitted flight (flock held
from admission to completion, so the interval is completion → start and a second request
cannot overlap it, across processes on this machine), and the target request's admission is
paced against the last recorded time before the hook allows the hop. When a flight is already
held in-process (an outer consumer leases the whole exchange), the decision runs inside that
flight and adds no wait of its own.

Two limits are **disclosed, not claimed**:

* **Across machines.** The budget enforces the interval per machine across processes. The
  ToU counts every machine the operator controls; martes cannot observe another host, so
  running concurrent instances on two machines against the same service breaches it, and it
  is the operator's to avoid (amendment 1 § 2.4). Disclosed here and in
  ``policy/README.md`` -- never implied as a guarantee.
* **The completion side of the target flight.** The hook returns before the target request
  goes on the wire, so the target's completion is not observable from here; the paced
  admission records the target's start, which spaces consecutive target starts at
  ``min_interval_seconds`` but cannot push the next start three seconds past a slow target's
  completion. A consumer that holds the budget lease across its whole exchange (acquire →
  fetch → complete) gets the full completion → start interval, and this decision then adds no
  wait of its own. Residual: without such a lease, a target on a budgeted host that takes
  longer than the interval to download can overlap the next admitted request. Disclosed, not
  silently absorbed.
"""

from __future__ import annotations

import asyncio
import re
import time
import urllib.parse
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final

import httpx2

from martes.audit import HostField
from martes.egress.errors import DependencyRateLimited, DependencyUnavailable, EgressRefused
from martes.egress.ratelimit import MachineRateBudget
from martes.egress.transport import REDIRECT_STATUSES, RobotsFetch
from martes.obs import get_logger

__all__ = [
    "CRAWL_DELAY_MAX_SECONDS",
    "ROBOTS_MAX_BYTES",
    "ROBOTS_MAX_REDIRECTS",
    "ROBOTS_PATH",
    "ROBOTS_PRODUCT_TOKEN",
    "ROBOTS_STATUS_CLASSES",
    "RobotsDecision",
]

_log = get_logger("martes.egress")

ROBOTS_PATH: Final = "/robots.txt"
ROBOTS_PRODUCT_TOKEN: Final = "martes"  # noqa: S105 -- the RFC product token, not a secret
ROBOTS_MAX_BYTES: Final = 512 * 1024
ROBOTS_MAX_REDIRECTS: Final = 5
CRAWL_DELAY_MAX_SECONDS: Final = 10.0
# The closed status-class set for a robots outcome (ruling § 4). This module stores it on the
# in-memory decision only -- never in a log or row (the C-22 row carries reason codes).
ROBOTS_STATUS_CLASSES: Final = frozenset(
    {"200", "4xx", "401/403", "429", "5xx", "timeout", "too_large", "redirects"}
)

_ENDPOINT_ID_HOST: Final = HostField()
_UNPARSEABLE_HOST: Final = "unparseable_host"
_DELAY_PATTERN: Final = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6})?")


def _audit_host(host: str) -> str:
    """The host shaped for a log line's ``endpoint_id`` (mirrors ``transport._audit_host``)."""
    try:
        return _ENDPOINT_ID_HOST.check(host.lower())
    except (TypeError, ValueError):
        return _UNPARSEABLE_HOST


def _host_of(url: httpx2.URL) -> str:
    return (url.host or "").lower()


def _port(url: httpx2.URL) -> int:
    if url.port is not None:
        return url.port
    return 443 if url.scheme == "https" else 80


class _RobotsFetchFailed(Exception):
    """Internal: the derived robots fetch failed before producing a classifiable status.

    ``status_class`` names the failure within ``ROBOTS_STATUS_CLASSES``; the caller maps every
    failure to the ruling's ``robots_unreachable``. It never carries URL or body text.
    """

    def __init__(self, status_class: str) -> None:
        super().__init__("the derived robots fetch failed")
        self.status_class = status_class


@dataclass(frozen=True)
class _Decision:
    """One host's robots outcome, cached for the run (per ``(scheme, host, port)``).

    ``groups`` holds the parsed document when the fetch succeeded (``None`` only with
    ``no_rules``). ``host_refusal`` is the ruling's code for a host-level refusal (auth
    denied, rate limited, unreachable); it is ``None`` when fetches to this host may proceed.
    ``delay`` is the resolved applicable crawl-delay seconds, or ``None``. ``no_rules`` marks
    the RFC § 2.3.1.5 "no rules apply" case. The per-path disallow verdict is decided per
    request from ``groups`` and is never cached on a host.
    """

    status_class: str
    groups: tuple[_Group, ...] | None  # the repo's own parse; defined below
    host_refusal: str | None
    delay: float | None
    delay_refusal: bool
    no_rules: bool


class RobotsDecision:
    """The robots decision for one run (ruling § 1's branch table, fail closed).

    ``machine_budget`` is the optional ``MachineRateBudget`` a covered host draws on; it is
    wired by the caller that builds the zones (the budget's state path comes from the run's
    0700 data dir). ``max_wait_seconds`` caps every budget wait the decision performs -- the
    derived robots fetch's admission and the target's paced admission alike. ``clock`` and
    ``sleep`` are constructor inputs so the pacing arithmetic can be checked without waiting
    in real time.
    """

    def __init__(
        self,
        *,
        machine_budget: MachineRateBudget | None = None,
        max_wait_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._machine_budget = machine_budget
        self._max_wait = max_wait_seconds
        self._clock = clock
        self._sleep = sleep
        self._cache: dict[tuple[str, str, int], _Decision] = {}
        # The monotonic start of the last request allowed for a crawl-delayed host: this
        # host's next request may not start before that start plus the delay. Host-keyed
        # (the ruling spaces the host, not the origin).
        self._delay_holds: dict[str, float] = {}

    async def __call__(self, fetch: RobotsFetch, url: httpx2.URL) -> None:
        """Decide the hop, or raise ``EgressRefused`` with ``zone=fetch.zone``."""
        key = (url.scheme, _host_of(url), _port(url))
        decision = self._cache.get(key)
        if decision is None:
            decision = await self._classify(fetch, key, url)
            self._cache[key] = decision
        if decision.host_refusal is not None:
            raise EgressRefused(decision.host_refusal, zone=fetch.zone)
        if decision.groups is not None and not self._rfc_allowed(decision.groups, str(url)):
            raise EgressRefused("robots_disallowed", zone=fetch.zone)
        if decision.delay_refusal:
            raise EgressRefused("robots_crawl_delay_too_long", zone=fetch.zone)
        # Allowed. The machine budget (when this host draws on one) paces the target
        # admission; then the crawl delay spaces the host's start-to-start interval.
        if (
            self._machine_budget is not None
            and self._machine_budget.covers(_host_of(url))
            and not self._machine_budget.flight_held()
        ):
            await self._pace_budget(fetch.zone)
        if decision.delay is not None:
            await self._pace_delay(_host_of(url), decision.delay)

    # -------------------------------------------------------------- the derived fetch

    async def _classify(
        self, fetch: RobotsFetch, key: tuple[str, str, int], target: httpx2.URL
    ) -> _Decision:
        """Fetch ``scheme://authority/robots.txt`` through the zone; apply the table."""
        scheme, host, port = key
        robots_url = f"{scheme}://{host}:{port}{ROBOTS_PATH}"
        budget = (
            self._machine_budget
            if self._machine_budget is not None and self._machine_budget.covers(host)
            else None
        )
        if budget is None or budget.flight_held():
            # No budget, or an outer consumer's lease already covers this exchange: the
            # derived fetch runs inside that flight (the outer acquire already spaced this
            # exchange's start against the last recorded completion).
            status_class, response = await self._guarded_fetch(fetch, robots_url)
            return self._decide(status_class, response, target)
        try:
            lease = await budget.acquire(max_wait_seconds=self._max_wait)
        except DependencyRateLimited:
            # The budget could not admit the robots fetch within the caller's cap, so the
            # document cannot be obtained: a refusal, classed ``timeout`` (ruling § 5).
            return _Decision("timeout", None, "robots_unreachable", None, False, False)
        try:
            status_class, response = await self._guarded_fetch(fetch, robots_url)
        finally:
            lease.complete()
        return self._decide(status_class, response, target)

    async def _guarded_fetch(
        self, fetch: RobotsFetch, url_text: str
    ) -> tuple[str, httpx2.Response | None]:
        """Fetch and follow redirects (at most five); every outcome the ruling's table does
        not classify collapses to the class named here and the ``robots_unreachable`` refusal:
        an off-``https`` or non-``/robots.txt`` redirect target, a redirect hop that fails a
        zone check, a body past the zone's cap, a network failure or timeout, a redirect
        chain past five, a status outside the table."""
        current = httpx2.URL(url_text)
        followed = 0
        try:
            while True:
                response = await self._one_fetch(fetch, str(current))
                if response.status_code not in REDIRECT_STATUSES:
                    return "200", response
                followed += 1
                location = response.headers.get("location")
                if followed > ROBOTS_MAX_REDIRECTS or not location:
                    raise _RobotsFetchFailed("redirects")
                try:
                    target = current.join(location).copy_with(fragment=None)
                except (httpx2.InvalidURL, TypeError, ValueError):
                    raise _RobotsFetchFailed("redirects") from None
                if not target.host:
                    raise _RobotsFetchFailed("redirects")
                current = target
        except _RobotsFetchFailed as failed:
            return failed.status_class, None

    @staticmethod
    async def _one_fetch(fetch: RobotsFetch, url_text: str) -> httpx2.Response:
        """One zone-governed fetch of the derived request, failures mapped to status classes.

        The seam (plan S-91) raises these **unrecorded**; this decision's own refusal -- the
        only one recorded, once, by the transport -- is what replaces them.
        """
        try:
            return await fetch.fetch(url_text)
        except EgressRefused as error:
            status_class = "too_large" if error.reason_code == "response_too_large" else "timeout"
            raise _RobotsFetchFailed(status_class) from error
        except (DependencyUnavailable, DependencyRateLimited):
            raise _RobotsFetchFailed("timeout") from None

    # -------------------------------------------------------------- the branch table

    @staticmethod
    def _decide(
        status_class: str | None, response: httpx2.Response | None, target: httpx2.URL
    ) -> _Decision:
        """The ruling's branch table, on the robots response (or the fetch failure)."""
        if response is None:
            return _Decision(
                status_class or "timeout", None, "robots_unreachable", None, False, False
            )
        status = response.status_code
        if status == 200:
            return RobotsDecision._document(response, target)
        if status in (401, 403):
            return _Decision("401/403", None, "robots_auth_denied", None, False, False)
        if status == 429:
            return _Decision("429", None, "robots_rate_limited", None, False, False)
        if 400 <= status < 500:
            return _Decision("4xx", None, None, None, False, False)  # RFC § 2.3.1.3: fetch
        if 500 <= status < 600:
            return _Decision("5xx", None, "robots_unreachable", None, False, False)
        # A status the table does not resolve (an unfollowable 3xx, a partial 2xx, …) is a
        # refusal, never a proceed (ruling § 5).
        return _Decision("timeout", None, "robots_unreachable", None, False, False)

    @staticmethod
    def _document(response: httpx2.Response, target: httpx2.URL) -> _Decision:
        """The 200 branch: parse (truncated at 500 KiB), rules, and the applicable delay."""
        body = response.content[:ROBOTS_MAX_BYTES]
        text = body.decode("utf-8", errors="replace")
        groups = _groups(text)
        resolved, delay = _crawl_delay(groups)
        if not groups:
            # RFC 9309 § 2.3.1.5: no rules apply. ``info`` log only, no audit row (ruling § 1).
            _log.info("robots_no_rules", endpoint_id=_audit_host(target.host or ""))
            return _Decision("200", None, None, None, False, True)
        if resolved and delay is not None and delay > CRAWL_DELAY_MAX_SECONDS:
            resolved, delay = False, None  # above the cap: refuse, never sleep unbounded
        return _Decision("200", groups, None, delay, not resolved, False)

    # -------------------------------------------------------------- rule selection

    @staticmethod
    def _rfc_allowed(groups: tuple[_Group, ...], url_text: str) -> bool:
        """The RFC 9309 § 2.2.2 verdict for ``url_text`` under the product token.

        The applicable groups are combined (§ 2.2.1, ``_applicable``); within them the
        most specific (longest) matching rule wins and a tie admits (§ 2.2.2); the rule
        and the URL are compared in the one canonical byte form both sides normalise
        to (``_normalize``), over which ``*`` matches any sequence and ``$`` anchors
        the end (§ 2.2.3). The standard-library parser decides nothing here: on the
        runtime's Python (3.12) its wildcards are inert and it does not combine
        matching groups, so the repo's own parse (``_groups``) is the whole decision
        path (amendment 1 § 5, Fix 1). No applicable group admits ("agent not found" --
        RFC § 2.2.2): the applicable set is selected among the groups this parse
        placed -- every rule and group the selection reads is one ``_groups`` placed,
        and an untranslatable rule is represented explicitly there (it matches
        anything and never admits), so the selection has no input the parse has not
        already made explicit.
        """
        applicable = _applicable(groups)
        if not applicable:
            return True  # no group names the token and no ``*`` group exists
        path = _match_path(url_text)
        best_len, allowed = -1, True
        for group in applicable:
            for rule in group.rules:
                if not _rule_matches(rule, path):
                    continue
                if rule.length > best_len:
                    best_len, allowed = rule.length, rule.allow
                elif rule.length == best_len and rule.allow:
                    allowed = True  # a tie admits (RFC § 2.2.2)
        return allowed

    # -------------------------------------------------------------- pacing

    async def _pace_budget(self, zone: str) -> None:
        """Admit the target request under the machine budget and record its start.

        The target's own completion is not observable from here; the recorded time is this
        admission (start), so consecutive target starts are spaced at ``min_interval_seconds``
        -- see the module docstring for the disclosed completion-side residual. A wait past
        ``max_wait_seconds`` refuses the hop as rate-limited.
        """
        budget = self._machine_budget
        if budget is None:
            return
        try:
            lease = await budget.acquire(max_wait_seconds=self._max_wait)
        except DependencyRateLimited as error:
            raise EgressRefused("robots_rate_limited", zone=zone) from error
        lease.complete()

    async def _pace_delay(self, host: str, delay: float) -> None:
        """Space ``host``'s request starts at least ``delay`` apart for the rest of the run."""
        now = self._clock()
        prior = self._delay_holds.get(host)
        start = max(now, (prior + delay) if prior is not None else now)
        if start > now:
            await self._sleep(start - now)
            now = self._clock()
        self._delay_holds[host] = max(start, now)


# ------------------------------------------------------------------ the parsed document


@dataclass(frozen=True)
class _Rule:
    """One ``Allow``/``Disallow`` line, over RFC 9309 § 2.2.2 / § 2.2.3.

    ``text`` is the pattern as written (percent-encoded, un-decoded). ``regex`` translates
    it (``*`` to any sequence between percent-decoded literal segments, everything else
    literal; § 2.2.3); ``anchored`` marks a pattern ending in ``$`` -- its match must span
    the whole path (§ 2.2.3), while an unanchored one matches a prefix (§ 2.2.2: the rule
    applies when the pattern, wildcards expanded, is a prefix of the path). ``length`` is
    the § 2.2.2 specificity and ``allow`` the verdict. An ``Allow`` line whose pattern
    cannot be evaluated is never a permission (amendment 1 § 9: a rule that fails to parse
    must not become one) -- it matches anything and refuses, and its translated absence
    stays explicit on the group.
    """

    text: str
    regex: re.Pattern[str] | None
    anchored: bool
    length: int
    allow: bool


def _normalize(part: str) -> str:
    """The one comparison byte form for both sides (RFC 9309 § 2.2.2, Figure 4).

    Every percent-encoded octet is decoded and then re-quoted, so only the unreserved
    set (letters, digits, ``-._~``) and ``/`` stay literal: a raw ``*``, ``$`` or
    space and the encoded ``%2A``, ``%24`` or ``%20`` all land on the same canonical
    bytes, while a reserved octet re-encodes -- ``%3F`` maps to ``%3F`` again, never
    to a live ``?``. Since the same normalisation runs on the rule and the URL, an
    encoding difference between them is not a channel. This mirrors the reference
    parser's own normaliser (CPython 3.14's RFC-9309 ``robotparser.normalize``); the
    structural characters are split off or preserved before it runs, so nothing the
    normaliser re-encodes can become a separator.
    """
    return urllib.parse.quote(
        urllib.parse.unquote(part, errors="surrogateescape"), errors="surrogateescape"
    )


def _rule(text: str, allow: bool) -> _Rule:
    """Build one rule; one that cannot be translated matches everything and never admits.

    The metacharacters and the structure are read from the pattern **as the publisher
    wrote it** (RFC 9309 § 2.2.3 Figure 6: a percent-encoded special character is
    matched verbatim): runs of non-metacharacter bytes are normalised (``_normalize``)
    around the raw ``*`` metacharacter and a raw ``?``, which keeps the path/query
    structure, and a raw ``$`` survives as the end-anchor marker ``_rule_matches``
    applies -- while ``%2A``/``%24`` re-encode to those literal bytes. A character that
    arrived through the encoding is that character, never a promoted metacharacter.
    Interpreting metacharacters after a whole-value decode was the D-1 regression
    (false allows: a disallowed literal-``$`` path fetched; false refuses: a one-file
    ``%2A`` rule swallowing siblings); decoding reserved octets at all was its round
    two (a raw ``?`` in a rule and a ``%3F`` in a URL were made the same octet). The
    reference parser's doubling collapses (``**`` to ``*``, a ``$``/``*`` run after
    ``$`` to ``$``) run first, exactly as they do there.
    """
    value = re.sub(r"\*{2,}", "*", text)
    value = re.sub(r"\$[$*]+", "$", value)
    path, sep, query = value.partition("?")
    path = re.sub(r"[^*$]+", lambda found: _normalize(found.group()), path)
    if sep:
        query = re.sub(r"[^=&*$]+", lambda found: _normalize(found.group()), query)
        path += "?" + query
    core, anchored = (path[:-1], True) if path.endswith("$") else (path, False)
    pattern = ".*".join(re.escape(segment) for segment in core.split("*"))
    try:
        regex: re.Pattern[str] | None = re.compile(pattern)
    except re.error:  # pragma: no cover - ``re.escape`` cannot produce a bad pattern
        regex = None
    if regex is None and allow:
        allow = False
    return _Rule(text=text, regex=regex, anchored=anchored, length=len(core), allow=allow)


def _rule_matches(rule: _Rule, path: str) -> bool:
    """§ 2.2.3: ``*`` any sequence, ``$`` the end, otherwise a literal prefix match."""
    if rule.regex is None:
        return True
    matched = rule.regex.fullmatch(path) if rule.anchored else rule.regex.match(path)
    return matched is not None


@dataclass(frozen=True)
class _Group:
    """One ``User-agent`` group: its tokens, its rules, and its crawl-delay values."""

    agents: tuple[str, ...]
    rules: tuple[_Rule, ...]
    delays: tuple[str, ...]


def _groups(text: str) -> tuple[_Group, ...]:
    """Parse the document into every group it declares, in file order (RFC 9309 § 2.1).

    Only a ``User-agent`` line and end of file terminate a group: blank and comment
    lines are ignored (§ 2.2.1) and stay no-ops even inside an accumulating group, so a
    rule after a blank line keeps the group it was written for instead of being dropped
    (finding D-2 -- a publisher's ``Disallow`` silently discarded, the path fetched).
    A ``User-agent`` line before any rules accumulates into the same group (consecutive
    ``User-agent`` lines are one group's token list); one after rule lines starts a new
    group. A group is kept even when it carries no rule-like line: a group naming the
    token governs alone (§ 2.2.1) and, having no rules, implicitly allows everything
    (§ 2.1) -- dropping it let a ``*`` group take over a file that named the token
    (finding D-3). Lines before any ``User-agent`` line are invalid (§ 2.2.1) and
    skipped. A rule pattern keeps the value exactly as written -- ``_rule`` identifies
    its metacharacters and its raw ``?`` on those raw bytes and normalises the rest to
    the canonical comparison form (the D-1 fix; a whole-value decode at parse time
    made ``%2A``/``%24`` live metacharacters, and a whole-URL decode at match time let
    a ``%3F`` become a separator); tokens and delays are percent-decoded once.
    Nothing is unplaceable: every group and every rule the selection reads was placed
    by this parse, and an untranslatable rule is represented explicitly -- it matches
    anything and never admits, so a rule that fails to parse cannot become a
    permission (finding S-3).
    """
    groups: list[_Group] = []
    agents: list[str] = []
    rules: list[_Rule] = []
    delays: list[str] = []
    content = False  # a rule-like line was seen since the group started accumulating

    def flush() -> None:
        nonlocal agents, rules, delays, content
        if agents:  # kept even ruleless (§ 2.1: the empty group implies allow-all)
            groups.append(_Group(tuple(agents), tuple(rules), tuple(delays)))
        agents, rules, delays = [], [], []
        content = False

    for line in text.splitlines():
        if not line:
            continue  # a blank line is ignored: it terminates no group (§ 2.2.1)
        comment = line.find("#")
        if comment >= 0:
            line = line[:comment]
        line = line.strip()
        if not line:
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            if content:
                flush()
            agents.append(urllib.parse.unquote(value))
        elif key == "disallow" and agents:
            rules.append(_rule(value, allow=not value))  # empty Disallow: allow-all (§ 2.2.2)
            content = True
        elif key == "allow" and agents:
            if value:
                rules.append(_rule(value, allow=True))
            content = True
        elif key == "crawl-delay" and agents:
            delays.append(urllib.parse.unquote(value))
            content = True
        elif key == "request-rate" and agents:
            content = True
    flush()
    return tuple(groups)


def _matches_token(agents: tuple[str, ...]) -> bool:
    """A group names the product token when one of its non-``*`` tokens equals it (§ 2.2.1).

    The comparison is case-insensitive **full-token equality**: a token that is merely a
    substring of the product token never names it. ``*`` is the wildcard, handled by
    ``_applicable``.
    """
    return any(agent != "*" and agent.lower() == ROBOTS_PRODUCT_TOKEN for agent in agents)


def _applicable(groups: tuple[_Group, ...]) -> tuple[_Group, ...]:
    """The groups that govern the product token, as one combined decision (§ 2.2.1).

    Every group whose ``User-agent`` token matches ``martes`` is combined (§ 2.2.1 MUST).
    A ``*`` group governs only when no group names the token -- and the **combination of
    all** ``*`` groups in that case, not the first one: the shipped stdlib-backed layer
    kept only the first matching group and the stdlib kept only the first ``*`` group,
    dropping every later ``Disallow`` with it (finding S-2).
    """
    named = tuple(group for group in groups if _matches_token(group.agents))
    if named:
        return named
    return tuple(group for group in groups if "*" in group.agents)


def _match_path(url_text: str) -> str:
    """The target string the rules match against, in the canonical comparison form.

    The URL is parsed **raw** first, so ``?`` (and ``#``) keep their RFC 3986
    structure: a percent-encoded ``%3F`` is a path octet, never a separator -- the
    decode runs per part after the split and every reserved character re-encodes in
    ``_normalize``. Decoding the whole URL before parsing let an encoded ``%3F``
    become a live query separator (and the rule's raw ``?`` a decoded one), refusing
    paths the publisher allowed (verifier cases E11/E12 of the D-1 round two). The
    match target is the **request target** -- path and query only -- normalised to the
    same canonical form the rule patterns normalise to, with ``=`` and ``&`` kept
    structural inside the query, so a percent-encoding difference between rule and URL
    is not a channel. The fragment is parsed and discarded: the wire never carries it
    (RFC 9112 § 3.2.1; RFC 3986 § 3.5), and the transport already strips it on the
    outbound request and on the provenance key.
    """
    parts = urllib.parse.urlsplit(url_text)
    path = _normalize(parts.path)
    if parts.query:
        query = re.sub(r"[^=&]+", lambda found: _normalize(found.group()), parts.query)
        path += "?" + query
    return path


# ------------------------------------------------------------------ crawl delay


def _crawl_delay(groups: tuple[_Group, ...]) -> tuple[bool, float | None]:
    """The applicable groups' crawl delay, from the same parse the rules read: ``(resolved,
    seconds)``.

    The combined applicable groups (``_applicable``) carry the delay, so a delay in a
    second matching group is seen (finding S-5). An unparseable value, or more than one
    value among the combined groups (a delay the policy cannot determine, ruling § 5),
    resolves ``False``: the fetch is refused with ``robots_crawl_delay_too_long`` rather
    than sleep without bound.
    """
    applicable = _applicable(groups)
    delays = [delay for group in applicable for delay in group.delays]
    if not delays:
        return True, None
    if len(delays) != 1:
        return False, None
    value = delays[0]
    if _DELAY_PATTERN.fullmatch(value) is None:
        return False, None
    return True, float(value)
