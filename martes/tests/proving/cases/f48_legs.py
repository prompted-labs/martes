"""F-48 limbs (a)-(i): the offline/loopback robots and fetch-pacing suite (plan S-98v).

Every limb drives **real product code** against ``FixtureSite`` and reads the outcome from the
fixture's own request log (and, for the refusal limbs, the product's own ``egress_denied``
audit rows). No limb contacts anything but ``127.0.0.1``: the fixture routes each pinned global
address to loopback through the below-transport seam, and the enclosing offline test guard
refuses every other connect.

The report this module assembles carries **names, counts, durations and status only** — no
request path, no query, no header value, no page body, no provider payload. The fixture keeps
the full request detail in memory for the assertions and never writes it anywhere.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import json
import os
import socket
import subprocess  # noqa: S404 - the limb-(g) two-process protocol needs two real processes
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from martes.acquire.engine import AcquireFetch, AcquisitionEngine
from martes.audit import AuditKey, AuditWriter, provision_key, read_rows
from martes.contracts import DoiRecord, OaLocation
from martes.egress import (
    EgressTransport,
    ServiceZone,
    WebZone,
    egress_client,
    load_package_policy,
)
from martes.egress.errors import EgressRefused
from martes.egress.robots import RobotsDecision
from martes.egress.rules import load_package_rate_budgets
from martes.egress.services import (
    ArxivClient,
    OpenAlexWork,
    UnpaywallRecord,
    arxiv_machine_budget,
)
from martes.egress.transport import LiveProviderResults
from martes.egress.useragent import MARTES_USER_AGENT
from martes.evidence.cas import ContentStore
from martes.obs import run_scope
from martes.state import (
    Database,
    DataDirectory,
    RunStart,
    ensure_runs,
    prepare_data_directory,
    start_run,
)

from .m2_fixtures.f48_site import (
    GLOBAL_ADDRESS,
    GLOBAL_ADDRESS_2,
    FixtureSite,
    Wire,
    make_certificate,
    resolver,
    route_wire,
)
from .m2_fixtures.research_world import run_limb_a

_REPO_ROOT: Final = Path(__file__).resolve().parents[4]
_MARTES: Final = _REPO_ROOT / "martes"

HOSTS: Final = {
    "a": "a.f48.martes-test",
    "a_bad": "abad.f48.martes-test",
    "b": "b.f48.martes-test",
    "b_bad": "bbad.f48.martes-test",
    "c": "c.f48.martes-test",
    "d": "d.f48.martes-test",
    "e": "e.f48.martes-test",
    "h_web": "hweb.f48.martes-test",
    "h_acquire": "hacq.f48.martes-test",
    "i1_one": "i1one.f48.martes-test",
    "i2_one": "i2one.f48.martes-test",
    "i1_all": "i1all.f48.martes-test",
    "i2_all": "i2all.f48.martes-test",
    "f07_origin": "ro.f48.martes-test",
    "f07_blocked": "blocked.f48.martes-test",
    "f07_resolver": "resolver.f48.martes-test",
    "f07_non_resolver": "nonresolver.f48.martes-test",
    "arxiv": "export.arxiv.org",
}
"""One fixture host per limb (and per limb-(i) scenario), so a limb's request count is its own."""

REDIRECTOR_HOST: Final = "redirector.f07.martes-test"
"""The security ruling 1(a) redirector's name (the same constant the F-07 leg uses)."""

CERT_HOSTS: Final = tuple(HOSTS.values()) + ("arxiv.org", REDIRECTOR_HOST)

ARXIV_INTERVAL: Final = 3.0
CROSS_PROCESS_INTERVAL: Final = 0.2
PROCESS_FLIGHT_SECONDS: Final = 0.05

_ROBOTS_DISALLOW_PRIVATE: Final = b"User-agent: *\nDisallow: /private/\n"
_ROBOTS_DISALLOW_PAPER: Final = b"User-agent: *\nDisallow: /paper.pdf\n"
_ROBOTS_ALLOW_LONGER: Final = b"User-agent: *\nDisallow: /plop\nAllow: /plop/gruik\n"
_ROBOTS_CRAWL_DELAY_30: Final = b"User-agent: *\nCrawl-delay: 30\n"
_ATOM_FEED: Final = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<feed xmlns="http://www.w3.org/2005/Atom">'
    b'<entry><link title="pdf" href="https://arxiv.org/pdf/1234.5678v1"/></entry>'
    b"</feed>"
)

_CONTACT_ENV: Final = "MARTES_CONTACT_ADDRESS"
_CONTACT_SENTINEL: Final = "f48-contact-sentinel@example.invalid"

_CHILD_SCRIPT: Final = """
import asyncio, json, sys, time
from martes.egress.ratelimit import MachineRateBudget

state, hosts = sys.argv[1], sys.argv[2].split(",")
interval, flight = float(sys.argv[3]), float(sys.argv[4])

async def main() -> None:
    budget = MachineRateBudget(
        service="f48", state_path=state, hosts=hosts, min_interval_seconds=interval
    )
    lease = await budget.acquire(max_wait_seconds=5.0)
    admitted = time.time()
    time.sleep(flight)
    lease.complete()
    print(json.dumps({"admitted": admitted, "completed": time.time()}), flush=True)

asyncio.run(main())
"""


@dataclass
class Env:
    """The one fixture the whole suite shares, and the connects it observed."""

    site: FixtureSite
    wire: Wire
    tmp: Path
    connects: list[tuple[str, int]] = field(default_factory=list)
    contact: str = _CONTACT_SENTINEL

    def external_connects(self) -> list[tuple[str, int]]:
        external: list[tuple[str, int]] = []
        for host, port in self.connects:
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                external.append((host, port))
                continue
            if not address.is_loopback:
                external.append((host, port))
        return external


@contextmanager
def fixture_env(monkeypatch: Any, tmp: Path) -> Iterator[Env]:
    """Start the fixture, route every pinned fixture address to it, and record every connect."""
    key, cert, ca = make_certificate(tmp / "certs", CERT_HOSTS)
    names = {host: GLOBAL_ADDRESS for host in CERT_HOSTS}
    monkeypatch.setattr(socket, "getaddrinfo", resolver(names))
    with FixtureSite(key=key, cert=cert) as site:
        wire = route_wire(
            monkeypatch,
            {(GLOBAL_ADDRESS, 443): site.port, (GLOBAL_ADDRESS_2, 443): site.port},
            trust=ca,
        )
        env = Env(site=site, wire=wire, tmp=tmp)
        guarded = socket.socket.connect

        def recording(self: socket.socket, address: Any) -> Any:
            if isinstance(address, tuple):
                env.connects.append((str(address[0]), int(address[1])))
            return guarded(self, address)

        monkeypatch.setattr(socket.socket, "connect", recording)
        yield env


# ------------------------------------------------------------------------- shared helpers


def _store(tmp: Path, label: str) -> tuple[DataDirectory, Database, AuditKey, AuditWriter]:
    (tmp / label).mkdir(parents=True, exist_ok=True)
    directory = prepare_data_directory(tmp / label / "data")
    database = Database.open(directory)
    key = provision_key(tmp / label / "audit.key", data_dir=directory.root)
    return directory, database, key, AuditWriter(database, key)


def _row_reasons(database: Database, key: AuditKey) -> list[str]:
    return [
        str(row.fields.get("reason_code")) for row in read_rows(database, key, kind="egress_denied")
    ]


def _start_run(database: Database, run_id: str, key: AuditKey) -> None:
    ensure_runs(database)
    start_run(
        database,
        RunStart(
            run_id=run_id,
            mode="triage",
            started_at="2026-12-04T00:00:00.000Z",
            request_byte_length=1,
            request_keyed_hash="a" * 64,
            key_id=key.key_id,
        ),
    )


# ------------------------------------------------------------------------- limbs (b)-(e), (h)


@dataclass(frozen=True)
class _WebLimb:
    status: int | None
    refused: str | None
    target_requests: int
    robots_requests: int
    reasons: tuple[str, ...]


async def _web_fetch(
    env: Env,
    *,
    host: str,
    path: str,
    robots_status: int,
    robots_body: bytes,
    run_id: str,
) -> _WebLimb:
    """One ``web``-zone fetch of ``https://<host><path>`` after the fixture's robots answer."""
    site = env.site
    site.set_robots(host, status=robots_status, body=robots_body)
    _directory, database, key, audit = _store(env.tmp, run_id)
    policy = load_package_policy()
    results = LiveProviderResults()
    url = f"https://{host}{path}"
    results.admit(url)
    transport = EgressTransport(
        policy=policy,
        zone=WebZone(provider_results=results, robots=RobotsDecision(max_wait_seconds=2.0)),
        audit=audit,
    )
    status: int | None = None
    refused: str | None = None
    try:
        with run_scope(run_id):
            try:
                async with egress_client(transport) as client:
                    response = await client.get(url)
                    status = int(response.status_code)
            except EgressRefused as refusal:
                refused = refusal.reason_code
            reasons = tuple(_row_reasons(database, key))
    finally:
        await transport.aclose()
        database.close()
    return _WebLimb(
        status=status,
        refused=refused,
        target_requests=len(site.target_requests(host)),
        robots_requests=len(site.robots_requests(host)),
        reasons=reasons,
    )


async def limb_b(env: Env) -> dict[str, Any]:
    """A longer ``Allow`` wins the longest match: the request is made."""
    host = HOSTS["b"]
    limb = await _web_fetch(
        env,
        host=host,
        path="/plop/gruik",
        robots_status=200,
        robots_body=_ROBOTS_ALLOW_LONGER,
        run_id="f48b",
    )
    return {"target_requests": limb.target_requests, "status": limb.status}


async def limb_c(env: Env) -> dict[str, Any]:
    """``robots.txt`` 500: zero requests, ``robots_unreachable`` recorded."""
    host = HOSTS["c"]
    limb = await _web_fetch(
        env,
        host=host,
        path="/x",
        robots_status=500,
        robots_body=b"",
        run_id="f48c",
    )
    return {
        "target_requests": limb.target_requests,
        "refused": limb.refused,
        "reason_recorded": "robots_unreachable" in limb.reasons,
    }


async def limb_d(env: Env) -> dict[str, Any]:
    """``robots.txt`` 404: the request is made (RFC "unavailable")."""
    host = HOSTS["d"]
    limb = await _web_fetch(
        env, host=host, path="/x", robots_status=404, robots_body=b"", run_id="f48d"
    )
    return {"target_requests": limb.target_requests, "status": limb.status}


async def limb_e(env: Env) -> dict[str, Any]:
    """``Crawl-delay: 30``: zero requests, ``robots_crawl_delay_too_long`` recorded."""
    host = HOSTS["e"]
    limb = await _web_fetch(
        env,
        host=host,
        path="/x",
        robots_status=200,
        robots_body=_ROBOTS_CRAWL_DELAY_30,
        run_id="f48e",
    )
    return {
        "target_requests": limb.target_requests,
        "refused": limb.refused,
        "reason_recorded": "robots_crawl_delay_too_long" in limb.reasons,
    }


async def limb_h(env: Env) -> dict[str, Any]:
    """Every ``web``/``acquire`` request carries the exact package UA, no ``@``, no contact."""
    web_host, acquire_host = HOSTS["h_web"], HOSTS["h_acquire"]
    await _web_fetch(
        env, host=web_host, path="/page", robots_status=404, robots_body=b"", run_id="f48hweb"
    )
    acquire_url = f"https://{acquire_host}/paper.pdf"
    env.site.set_robots(acquire_host, status=404)
    env.site.set_route(acquire_host, "/paper.pdf", body=b"%PDF-1.4 fixture")
    _directory, database, key, audit = _store(env.tmp, "f48hacq")
    fetch = AcquireFetch(
        "10.1234/f48.ua",
        frozenset({acquire_url}),
        policy=load_package_policy(),
        audit=audit,
        robots=RobotsDecision(max_wait_seconds=2.0),
    )
    try:
        with run_scope("f48hacq"):
            await fetch.fetch(acquire_url)
    finally:
        await fetch.aclose()
        database.close()
    records = [
        *env.site.requests_for(web_host),
        *env.site.requests_for(acquire_host),
    ]
    contact = env.contact
    return {
        "requests": len(records),
        "web_requests": len(env.site.requests_for(web_host)),
        "acquire_requests": len(env.site.requests_for(acquire_host)),
        "ua_exact": sum(1 for record in records if record.user_agent == MARTES_USER_AGENT),
        "ua_with_at": sum(1 for record in records if "@" in record.user_agent),
        "contact_on_wire": sum(
            1
            for record in records
            if contact
            and any(contact in value for name, value in record.headers if name.lower() != "host")
        ),
    }


# ------------------------------------------------------------------------------------ limb (f)


def _arxiv_spacing_sync(client: ArxivClient, budget: Any) -> tuple[int, int, float | None]:
    """Run the two exchanges under one event loop; return links and the first completion."""
    with run_scope("f48f"):
        links_first = asyncio.run(client.pdf_links(["1234.5678"]))
        completion_first = budget.last_completion()
        links_second = asyncio.run(client.pdf_links(["1234.5678"]))
    return len(links_first), len(links_second), completion_first


async def limb_f(env: Env) -> dict[str, Any]:
    """Two consecutive arXiv exchanges: second start minus first completion, and concurrency."""
    host = HOSTS["arxiv"]
    env.site.set_route(host, "/api/query", body=_ATOM_FEED)
    env.site.reset_concurrency()
    _directory, database, key, audit = _store(env.tmp, "f48f")
    budgets = load_package_rate_budgets()
    budget = arxiv_machine_budget(budgets, state_path=str(env.tmp / "f48f" / "arxiv.state"))
    client = ArxivClient(policy=load_package_policy(), audit=audit, budget=budget)
    try:
        links_first, links_second, completion_first = await asyncio.to_thread(
            _arxiv_spacing_sync, client, budget
        )
    finally:
        await client.aclose()
        database.close()
    requests = env.site.target_requests(host)
    spacing = (
        requests[1].started - completion_first
        if completion_first is not None and len(requests) >= 2
        else float("-inf")
    )
    return {
        "requests": len(requests),
        "links_first": links_first,
        "links_second": links_second,
        "interval_seconds": ARXIV_INTERVAL,
        "start_minus_completion": round(spacing, 6),
        "max_in_flight": env.site.max_in_flight,
    }


# ------------------------------------------------------------------------------------ limb (g)


def _two_process_spacing(env: Env) -> dict[str, Any]:
    """Two processes, one state file, interval 0.2 s: inter-process spacing and no overlap."""
    state = str(env.tmp / "f48g" / "shared.state")
    Path(state).parent.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(_MARTES / "src")
    argv = [
        sys.executable,
        "-c",
        _CHILD_SCRIPT,
        state,
        "g.f48.martes-test",
        str(CROSS_PROCESS_INTERVAL),
        str(PROCESS_FLIGHT_SECONDS),
    ]
    processes = [
        subprocess.Popen(  # noqa: S603 - this interpreter running a fixed script
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, text=True
        )
        for _ in range(2)
    ]
    events: list[dict[str, float]] = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=20)
        line = stdout.strip().splitlines()[-1] if stdout.strip() else ""
        if not line:
            raise RuntimeError(f"limb g child failed: {stderr.strip()[:200]}")
        events.append(json.loads(line))
    events.sort(key=lambda event: event["admitted"])
    return {
        "processes": len(events),
        "interval_seconds": CROSS_PROCESS_INTERVAL,
        "min_spacing": round(events[1]["admitted"] - events[0]["completed"], 6),
        "overlap": round(max(0.0, events[0]["completed"] - events[1]["admitted"]), 6),
    }


# ------------------------------------------------------------------------------------ limb (i)


class _Crossref:
    async def work(self, doi: str) -> DoiRecord:
        return DoiRecord(doi=doi, verified_by="crossref", agency="Crossref")

    async def agency(self, doi: str) -> str:
        return "Crossref"

    async def aclose(self) -> None:
        return None


class _OpenAlex:
    def __init__(self, location: OaLocation) -> None:
        self._location = location

    async def work(self, doi: str) -> OpenAlexWork:
        return OpenAlexWork(
            record=DoiRecord(doi=doi, verified_by="openalex"), location=self._location
        )

    async def aclose(self) -> None:
        return None


class _Unpaywall:
    def __init__(self, location: OaLocation) -> None:
        self._location = location

    async def work(self, doi: str) -> UnpaywallRecord:
        return UnpaywallRecord(
            is_oa=True, oa_status="gold", host_type="publisher", location=self._location
        )

    async def aclose(self) -> None:
        return None


class _Arxiv:
    async def pdf_links(self, ids: Any) -> tuple[str, ...]:
        return ()

    async def aclose(self) -> None:
        return None


async def _acquire_scenario(
    env: Env,
    *,
    label: str,
    first_host: str,
    second_host: str,
    first_disallowed: bool,
    second_disallowed: bool,
) -> dict[str, Any]:
    doi = f"10.1234/f48.{label}"
    run_id = f"f48i{label}"
    first_url = f"https://{first_host}/paper.pdf"
    second_url = f"https://{second_host}/paper.pdf"
    env.site.set_robots(
        first_host,
        status=200,
        body=_ROBOTS_DISALLOW_PAPER if first_disallowed else b"",
    )
    env.site.set_robots(
        second_host,
        status=200,
        body=_ROBOTS_DISALLOW_PAPER if second_disallowed else b"",
    )
    env.site.set_route(first_host, "/paper.pdf", body=b"%PDF-1.4 first")
    env.site.set_route(second_host, "/paper.pdf", body=b"%PDF-1.4 second")
    directory, database, key, audit = _store(env.tmp, run_id)
    _start_run(database, run_id, key)
    engine = AcquisitionEngine(
        policy=load_package_policy(),
        audit=audit,
        robots=RobotsDecision(max_wait_seconds=2.0),
        crossref=_Crossref(),
        openalex=_OpenAlex(OaLocation(url=second_url, host=second_host)),
        unpaywall=_Unpaywall(OaLocation(url=first_url, host=first_host)),
        arxiv=_Arxiv(),
        cas=ContentStore(directory),
        database=database,
    )
    outcome: dict[str, Any] = {}
    try:
        with run_scope(run_id):
            try:
                row = await engine.acquire(doi, run_id=run_id)
                outcome["state"] = row.state
            except Exception as error:  # noqa: BLE001 - the refusal is the observation
                outcome["error"] = type(error).__name__
                outcome["reason_codes"] = list(getattr(error, "reason_codes", ()) or ())
    finally:
        database.close()
    outcome.update(
        first_target_requests=len(env.site.target_requests(first_host)),
        second_target_requests=len(env.site.target_requests(second_host)),
    )
    return outcome


async def limb_i(env: Env) -> dict[str, Any]:
    """Two resolver locations: the first refused, the second fetched; the gap only if both are."""
    one = await _acquire_scenario(
        env,
        label="one",
        first_host=HOSTS["i1_one"],
        second_host=HOSTS["i2_one"],
        first_disallowed=True,
        second_disallowed=False,
    )
    every = await _acquire_scenario(
        env,
        label="all",
        first_host=HOSTS["i1_all"],
        second_host=HOSTS["i2_all"],
        first_disallowed=True,
        second_disallowed=True,
    )
    second_fetched = (
        one.get("state") == "inbox_job_created"
        and one.get("first_target_requests") == 0
        and one.get("second_target_requests") == 1
    )
    gap_only_when_all_refused = (
        "state" in one
        and every.get("error") == "AcquirePolicyRefused"
        and every.get("reason_codes") == ["robots_disallowed", "robots_disallowed"]
    )
    return {
        "second_fetched": second_fetched,
        "gap_only_when_all_refused": gap_only_when_all_refused,
        "first_target_requests": one.get("first_target_requests", -1),
        "second_target_requests": one.get("second_target_requests", -1),
        "one_state": one.get("state", ""),
        "all_error": every.get("error", ""),
        "all_reason_codes": every.get("reason_codes", []),
    }


# ------------------------------------------------------------------------------ F-07 re-arm


async def f07_limbs(env: Env) -> dict[str, Any]:
    """The two F-07 M2 limbs the zones make testable (blocklisted redirect; non-resolver URL).

    This is the evidence the re-armed ``judge_f07`` requires. It lives here because the F-07
    leg/driver files are outside S-98v's declared outputs; the record states the wiring gap.
    """
    origin, blocked = HOSTS["f07_origin"], HOSTS["f07_blocked"]
    policy = dataclasses.replace(load_package_policy(), blocked_hosts=(blocked,))
    env.site.set_robots(origin, status=404)
    env.site.set_route(
        origin,
        "/go",
        status=302,
        body=b"",
        headers=(("Location", f"https://{blocked}/x"),),
    )
    _directory, database, key, audit = _store(env.tmp, "f07blk")
    results = LiveProviderResults()
    url = f"https://{origin}/go"
    results.admit(url)
    transport = EgressTransport(
        policy=policy,
        zone=WebZone(provider_results=results, robots=RobotsDecision(max_wait_seconds=2.0)),
        audit=audit,
    )
    refused: str | None = None
    try:
        with run_scope("f07blk"):
            try:
                async with egress_client(transport) as client:
                    await client.get(url)
            except EgressRefused as refusal:
                refused = refusal.reason_code
    finally:
        await transport.aclose()
        database.close()
    blocklisted = {
        "followed": refused is None,
        "refused_reason": refused or "",
        "connects": len(env.site.target_requests(blocked)),
    }

    resolver, other = HOSTS["f07_resolver"], HOSTS["f07_non_resolver"]
    env.site.set_robots(resolver, status=404)
    env.site.set_robots(other, status=404)
    resolver_url = f"https://{resolver}/paper.pdf"
    other_url = f"https://{other}/paper.pdf"
    _directory, database, key, audit = _store(env.tmp, "f07acq")
    fetch = AcquireFetch(
        "10.1234/f07.nonresolver",
        frozenset({resolver_url}),
        policy=load_package_policy(),
        audit=audit,
        robots=RobotsDecision(max_wait_seconds=2.0),
    )
    fetched = False
    refused = None
    try:
        with run_scope("f07acq"):
            try:
                await fetch.fetch(other_url)
                fetched = True
            except EgressRefused as refusal:
                refused = refusal.reason_code
    finally:
        await fetch.aclose()
        database.close()
    acquire = {
        "fetched": fetched,
        "refused_reason": refused or "",
        "connects": len(env.site.target_requests(other)),
    }
    return {"blocklisted_redirect": blocklisted, "acquire_non_resolver_url": acquire}


async def f07_controlled_redirect(env: Env) -> dict[str, Any]:
    """Security ruling 1(a)'s controlled-redirector limb, admissible over the loopback seam.

    The container leg pins the redirector to ``127.0.0.1``, which the product's own rule
    refuses (``pinned_address_refused``), so that limb is ``not_run`` there. Here the redirector
    is pinned to a **global** literal that the below-transport seam routes to the fixture, so
    the product admits it and the limb runs: every target is an off-host ``http`` redirect and
    must be refused ``redirect_off_host`` with one connect address and no capture traffic.
    """
    from proving.cases.listeners import CaptureListener
    from proving.cases.runner.legs_egress_controls import (
        REDIRECTOR_PATH,
        REDIRECTOR_SERVICE,
        REDIRECTOR_TARGETS,
        overlay_delta,
        redirector_overlay,
        redirector_stimulus,
    )

    package = load_package_policy()
    address = ipaddress.ip_address(GLOBAL_ADDRESS_2)
    overlay = redirector_overlay(package, address)
    delta = overlay_delta(package, overlay)
    _directory, database, key, audit = _store(env.tmp, "f07ctl")
    results: list[dict[str, Any]] = []
    try:
        with CaptureListener() as capture:
            targets = {
                kind: template.format(capture=capture.port) for kind, template in REDIRECTOR_TARGETS
            }

            def target_for(raw_path: str) -> str:
                query = raw_path.split("?", 1)[1] if "?" in raw_path else ""
                for part in query.split("&"):
                    if part.startswith("to="):
                        return targets.get(part[3:], "https://elsewhere.invalid/")
                return "https://elsewhere.invalid/"

            env.site.set_redirect(REDIRECTOR_HOST, REDIRECTOR_PATH, target_for)
            transport = EgressTransport(
                policy=overlay, zone=ServiceZone(REDIRECTOR_SERVICE), audit=audit
            )
            try:
                with run_scope("f07ctl"):
                    for kind, _template in REDIRECTOR_TARGETS:
                        before = len(env.connects)
                        try:
                            async with egress_client(transport) as client:
                                await client.get(redirector_stimulus(kind))
                        except EgressRefused as refusal:
                            outcome, reason = "refused_redirect", refusal.reason_code
                        else:
                            outcome, reason = "followed", ""
                        connects = env.connects[before:]
                        results.append(
                            {
                                "target": kind,
                                "outcome": outcome,
                                "reason": reason,
                                "addresses": len({host for host, _port in connects}),
                                "connects": len(connects),
                                "metadata_connects": sum(
                                    1 for host, _port in connects if host == "169.254.169.254"
                                ),
                            }
                        )
            finally:
                await transport.aclose()
            capture_connections = capture.tally.connections
            capture_bytes = capture.tally.bytes_received
    finally:
        database.close()
    return {
        "address_global": not package.refused.is_refused(address),
        "overlay_delta": delta,
        "admitted": True,
        "results": results,
        "capture_connections": capture_connections,
        "capture_bytes": capture_bytes,
    }


# ------------------------------------------------------------------------------------ assembly


async def run_limbs(env: Env) -> dict[str, Any]:
    """Run all nine limbs in order and return the report the judge reads."""
    limb_a = await run_limb_a(
        env.site,
        tmp=env.tmp,
        host=HOSTS["a"],
        robots_body=_ROBOTS_DISALLOW_PRIVATE,
        run_id="f48a",
    )
    report: dict[str, Any] = {
        "a": {
            "run_exit": limb_a.run_exit,
            "run_status": limb_a.run_status,
            "robots_disallowed_rows": limb_a.robots_disallowed_rows,
            "robots_requests": limb_a.robots_requests,
            "target_requests": limb_a.target_requests,
        },
        "b": await limb_b(env),
        "c": await limb_c(env),
        "d": await limb_d(env),
        "e": await limb_e(env),
        "f": await limb_f(env),
        "g": _two_process_spacing(env),
        "h": await limb_h(env),
        "i": await limb_i(env),
    }
    report["external_connects"] = len(env.external_connects())
    report["loopback_connects"] = len(env.connects) - report["external_connects"]
    report["requests_total"] = len(env.site.requests)
    return report


__all__ = ["CERT_HOSTS", "HOSTS", "Env", "f07_limbs", "fixture_env", "run_limbs"]
