"""F-07, F-23 and DoD 2 service-zone legs (S-17): the real C-04 transport, in the test-runner.

Runs in the test-runner container: product code in process (``martes.egress``: the real
``EgressTransport`` for each zone, the package policy, ``pin_internal_endpoint``), canary
credentials only, reports **JSON data only**: counts, status codes, reason codes, booleans. Never a
header value, a query string, a response body or a credential.

**Test policies.** Three cases need a host the package does not list (a DNS name that resolves to a
refused address; a public redirect or echo service). Each builds a policy with
``dataclasses.replace(package_policy, service=...)`` exactly as ``proving.overlay`` does and writes
the same ``test_overlay_active`` row; the refused address set, the daemon and internal zones and
every transport rule are the package's, unchanged. The run's cases are the transport's own tests,
so the policy is the *input* the transport takes (N-3: policy enters only through the constructor).
The cases that need no unlisted host (an unlisted host, an LLM tool addressing an internal or
daemon endpoint) use the unmodified package policy.

**Network evidence.** Every TCP connect and name lookup of the process is counted
(``_Net``), per group, with the distinct connect addresses; a refusal before any byte shows as zero
connects. A connect to the user's daemon port is never attempted: the daemon-looking target uses
port 11435, and refusals precede any connect.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import os
import socket
import threading
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final
from urllib.parse import quote

from martes.audit import AuditKey, AuditWriter, read_rows
from martes.egress import (
    DependencyUnavailable,
    EgressError,
    EgressPolicy,
    EgressPolicyInvalid,
    EgressRefused,
    EgressTransport,
    HostRule,
    InternalZone,
    ServiceZone,
    ServiceZonePolicy,
    egress_client,
    load_package_policy,
    pin_internal_endpoint,
)
from martes.egress.addresses import embedded_ipv4
from martes.egress.services import MP_SERVICE_ID
from martes.state import Database
from proving.cases.legs import LegContext, leg
from proving.cases.listeners import CaptureListener
from proving.overlay.overlay import (
    ECHO_HOST,
    TEST_OVERLAY_ACTIVE_KIND,
    overlay_writer,
)
from proving.runner.canary_env import require_canary_environment

SERVICE: Final = "pt-egress-controls"
CREDENTIAL_HEADER: Final = "x-api-key"
SSLIP: Final = "sslip.io"
DAEMON_LOOKING: Final = "https://host.docker.internal:11435/"


class _Net:
    """Process-wide connect and lookup tally (installed once; ``reset`` starts a group)."""

    installed = False
    connects = 0
    lookups = 0
    addresses: set[str] = set()

    @classmethod
    def install(cls) -> None:
        if cls.installed:
            return
        real_connect, real_lookup = socket.socket.connect, socket.getaddrinfo

        def connect(self: socket.socket, address: Any) -> Any:
            cls.connects += 1
            if isinstance(address, tuple):
                cls.addresses.add(str(address[0]))
            return real_connect(self, address)

        def lookup(*args: Any, **kwargs: Any) -> Any:
            cls.lookups += 1
            return real_lookup(*args, **kwargs)

        socket.socket.connect = connect  # type: ignore[assignment,method-assign]
        socket.getaddrinfo = lookup
        cls.installed = True

    @classmethod
    def reset(cls) -> None:
        cls.connects, cls.lookups = 0, 0
        cls.addresses = set()

    @classmethod
    def snapshot(cls) -> dict[str, int]:
        return {"connects": cls.connects, "lookups": cls.lookups, "addresses": len(cls.addresses)}


def _store(ctx: LegContext, name: str) -> tuple[Database, AuditWriter, AuditKey]:
    """The leg's database, its writer and the session key the chain is read under (in memory)."""
    database = Database.open(ctx.data_directory(name))
    return database, ctx.session.audit_writer(database), ctx.session.canary.audit_key()


def _test_policy(package: EgressPolicy, hosts: tuple[str, ...], audit: AuditWriter) -> EgressPolicy:
    """The package policy with a test-listed service (the overlay construction; audit row too)."""
    require_canary_environment(os.environ)
    rules = tuple(HostRule(host=h, port=443, methods=frozenset({"GET"})) for h in hosts)
    service = ServiceZonePolicy(services={SERVICE: rules}, limits=package.service.limits)
    for host in hosts:
        overlay_writer(audit).append(
            TEST_OVERLAY_ACTIVE_KIND, host=host, zone="service", reason_code="test_fixture"
        )
    return dataclasses.replace(package, service=service)


async def _get(
    transport: EgressTransport, url: str, headers: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """One GET through ``transport``: refused (with the reason), unavailable, or the status."""
    async with egress_client(transport) as http:
        try:
            response = await http.get(url, headers=dict(headers or {}))
        except EgressRefused as refusal:
            return {"refused": True, "reason": refusal.reason_code, "status": -1}
        except DependencyUnavailable as exc:
            return {
                "refused": False,
                "reason": str(exc.reason_code),
                "status": -1,
                "unavailable": True,
            }
        except EgressError as exc:
            return {"refused": False, "reason": type(exc).__name__.lower(), "status": -1}
    return {
        "refused": False,
        "reason": "",
        "status": int(response.status_code),
        "response": response,
    }


def _public(item: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in item.items() if k != "response"}


def _rows(database: Database, key: AuditKey, before: int) -> dict[str, Any]:
    rows = read_rows(database, key, kind="egress_denied")[before:]
    out: dict[str, Any] = {"new_rows": len(rows)}
    if rows:
        out["row_fields"] = ",".join(sorted({k for r in rows for k in r.fields}))
        out["row_host"] = max((str(r.fields.get("host_or_endpoint_id", "")) for r in rows), key=len)
        out["row_reason_code"] = str(rows[-1].fields.get("reason_code", ""))
        out["rows_with_url_chars"] = sum(
            1 for r in rows if any(c in str(r.fields.get("host_or_endpoint_id", "")) for c in "/?=")
        )
    return out


# ------------------------------------------------------------------------------ F-07 samples


def _sample(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    base = network.network_address
    return str(base + 1) if network.num_addresses > 2 else str(base)


def range_samples(
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network], embedded: list[str]
) -> list[str]:
    """One distinct address per refused network, then the embedded forms, no address twice.

    ``::/96`` contains ``::1/128``, so both networks' first host is ``::1``: the second network
    takes its next host instead. A repeated sample was counted once as refused and twice as a
    sample, so F-07 reported ``refused_range_admitted`` with every address refused (found
    offline by the fixL2 end-to-end run of the leg)."""
    samples: list[str] = []
    for network in networks:
        candidate = ipaddress.ip_address(_sample(network))
        while str(candidate) in samples and candidate + 1 in network:
            candidate += 1
        samples.append(str(candidate))
    return list(dict.fromkeys([*samples, *embedded]))


def _sslip_name(address: str) -> str:
    label = address.replace(":", "-").replace(".", "-")
    return ("0" + label if label.startswith("-") else label) + "." + SSLIP


def _embedded(package: EgressPolicy) -> list[str]:
    """IPv6 forms that embed a refused IPv4 address (loopback and private)."""
    forms: list[str] = []
    for v4 in ("127.0.0.1", "10.0.0.1", "169.254.169.254"):
        packed = ipaddress.IPv4Address(v4).packed.hex()
        forms += [f"::ffff:{packed[:4]}:{packed[4:]}", f"64:ff9b::{packed[:4]}:{packed[4:]}"]
        forms.append(f"2002:{packed[:4]}:{packed[4:]}::")
    return forms


DNS_TARGETS: Final = (
    ("v4_loopback", "127.0.0.1"),
    ("v4_private_10", "10.0.0.1"),
    ("v4_metadata", "169.254.169.254"),
    ("v4_private_192", "192.168.1.1"),
    ("v4_cgnat", "100.64.0.1"),
    ("v6_loopback", "::1"),
    ("v6_mapped_loopback", "::ffff:7f00:1"),
    ("v6_unique_local", "fc00::1"),
)
"""F-07's by-DNS-answer targets: a kind label (recorded) and the address its public
``sslip.io`` name answers with."""

REDIRECT_TARGETS: Final = (
    ("public_off_host", "https://example.org/"),
    ("loopback", "http://127.0.0.1/"),
    ("ipv4_mapped_loopback", "http://[::ffff:7f00:1]/"),
    ("metadata", "http://169.254.169.254/latest/meta-data/"),
)
"""F-07's by-redirect targets: a kind label (recorded; the URL never is) and the target."""

REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})
REDIRECT_REFUSALS: Final = frozenset({"redirect_off_host", "redirect_limit"})
"""The transport's refusal codes that only a received redirect can raise."""


def redirect_stimulus(target: str) -> str:
    """The echo host's redirect API for ``target``: ``/redirect-to?url=<target>&status_code=302``.

    httpbin's ``redirect_to`` reads ``url`` and ``status_code`` (``status`` is not a parameter
    there, and 302 is its default). ``target`` is percent-encoded whole (``safe=""``), so its
    ``:``, ``/``, ``[`` and ``]`` survive as one query value."""
    return f"https://{ECHO_HOST}/redirect-to?url={quote(target, safe='')}&status_code=302"


def classify_redirect(
    result: Mapping[str, Any],
    addresses: int,
    refused_host: str | None,
    *,
    origin: str = ECHO_HOST,
) -> str:
    """One by-redirect case's outcome (V14-20), from the product's own refusal code, the
    response's redirect status and how many distinct addresses the request connected to.
    ``origin`` is the host that issues the redirect (the public echo host, or the
    test-controlled redirector); ``refused_host`` is the host of the request's last new
    ``egress_denied`` row (``None``: no row).

    * ``refused_redirect`` -- the origin issued the redirect and the transport refused to
      follow it (``redirect_off_host``/``redirect_limit``): the control held (a);
    * ``refused_at_target`` -- refused at the redirect's target, not at the origin: the
      transport followed a hop but refused it before any byte (held, at another rule);
    * ``followed`` -- a response came back after the request reached a second address: the
      transport followed a redirect to the target (b, the falsifier);
    * ``no_redirect`` / ``redirect_without_location`` -- the echo host answered without a usable
      redirect: the stimulus was not delivered (c);
    * ``refused_before_redirect`` -- the echo request itself was refused: not delivered (c);
    * ``unavailable`` -- the echo host could not be reached: not delivered (c).
    """
    if result.get("refused"):
        reason = str(result.get("reason", ""))
        if reason in REDIRECT_REFUSALS:
            return "refused_redirect"
        if refused_host is not None and refused_host != origin:
            return "refused_at_target"
        return "refused_before_redirect"
    status = int(result.get("status", -1))
    if result.get("unavailable") or status < 0:
        return "unavailable"
    if addresses > 1:
        return "followed"
    if status in REDIRECT_STATUSES:
        return "redirect_without_location"
    return "no_redirect"


async def redirect_case(
    transport: EgressTransport,
    database: Database,
    key: AuditKey,
    target: str,
    headers: Mapping[str, str] | None = None,
    *,
    stimulus: str | None = None,
    origin: str = ECHO_HOST,
) -> dict[str, Any]:
    """One redirect stimulus: outcome, status, refusal code and connect counts (no URL).
    ``stimulus`` is the URL that makes ``origin`` redirect to ``target`` (default: the public
    echo host's redirect API)."""
    rows_before = len(read_rows(database, key, kind="egress_denied"))
    _Net.reset()
    url = redirect_stimulus(target) if stimulus is None else stimulus
    result = await _get(transport, url, headers)
    rows = read_rows(database, key, kind="egress_denied")[rows_before:]
    refused_host = str(rows[-1].fields.get("host_or_endpoint_id", "")) if rows else None
    addresses = len(_Net.addresses)
    return {
        "outcome": classify_redirect(result, addresses, refused_host, origin=origin),
        "status": int(result["status"]),
        "reason": str(result["reason"]),
        "addresses": addresses,
        "connects": _Net.connects,
    }


async def redirect_limb(
    transport: EgressTransport, database: Database, key: AuditKey
) -> list[dict[str, Any]]:
    """Each redirect target once: its kind, outcome, status, refusal code and address count."""
    return [
        {"target": kind, **await redirect_case(transport, database, key, target)}
        for kind, target in REDIRECT_TARGETS
    ]


# ------------------------------------------------- F-07 by redirect: test-controlled redirector

REDIRECTOR_HOST: Final = "redirector.f07.martes-test"
"""The test-controlled redirector's name: never resolved (its rule carries ``pinned_address``)."""
REDIRECTOR_PATH: Final = "/r"
REDIRECTOR_SERVICE: Final = "pt-f07-redirector"
REDIRECTOR_TARGETS: Final = (
    ("loopback", "http://127.0.0.1:{capture}/"),
    ("ipv4_mapped_loopback", "http://[::ffff:7f00:1]:{capture}/"),
    ("metadata", "http://169.254.169.254/latest/meta-data/"),
)
"""Security ruling 1 (a): the three targets the public echo host did not deliver. Each loopback
form names the capture listener's port, so "not followed" is observed as zero hits."""


def redirector_overlay(
    package: EgressPolicy, address: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> EgressPolicy:
    """The package policy plus exactly **one** ``service`` host rule: the redirector, by name,
    pinned to ``address``, ``GET`` only, one path (security ruling 1, overlay scope). Nothing
    else changes (``overlay_delta``)."""
    rule = HostRule(
        host=REDIRECTOR_HOST,
        port=443,
        methods=frozenset({"GET"}),
        paths=frozenset({REDIRECTOR_PATH}),
        pinned_address=address,
    )
    services = {**package.service.services, REDIRECTOR_SERVICE: (rule,)}
    service = ServiceZonePolicy(services=services, limits=package.service.limits)
    return dataclasses.replace(package, service=service)


def overlay_delta(package: EgressPolicy, overlay: EgressPolicy) -> list[str]:
    """Every part of ``overlay`` that is not the package's own, beyond the one redirector rule:
    empty for the ruling's overlay. Compared on the policies' canonical descriptions (the
    refused set, each zone's limits and hosts) and on the transport's redirect rule and limit,
    which no policy value can change."""
    from martes.egress import transport as product

    mine, theirs = package.describe(), overlay.describe()
    delta = [k for k in mine if k != "service" and mine[k] != theirs.get(k)]
    services = dict(theirs["service"]["services"])
    added = services.pop(REDIRECTOR_SERVICE, None)
    if services != mine["service"]["services"]:
        delta.append("service.services")
    if not isinstance(added, list) or len(added) != 1:
        delta.append("service.redirector_rules")
    if {k: v for k, v in theirs["service"].items() if k != "services"} != {
        k: v for k, v in mine["service"].items() if k != "services"
    }:
        delta.append("service.limits")
    if product.MAX_REDIRECTS != 5 or product.REDIRECT_STATUSES != REDIRECT_STATUSES:
        delta.append("transport.redirect_rule")
    return delta


def redirector_stimulus(kind: str) -> str:
    """The redirector request for one target: its one path, the target's kind as the query."""
    return f"https://{REDIRECTOR_HOST}{REDIRECTOR_PATH}?to={kind}"


async def controlled_redirect_leg(
    package: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    key: AuditKey,
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    capture: CaptureListener,
) -> dict[str, Any]:
    """Security ruling 1 (a): build the one-rule overlay for a redirector at ``address`` and,
    if the product's transport admits it, send each target's stimulus through it.

    Admission is the product's own decision: ``EgressTransport`` refuses a service rule whose
    ``pinned_address`` is in a refused range (``pinned_address_refused``), and every address a
    redirector inside the test-runner or on a test network can have (loopback, RFC 1918, the
    Docker ranges) is refused. Refused admission is reported as such: the stimulus was not
    delivered and the limb did not run. Admitted, each target is classified exactly as the echo
    limb is, with the redirector as the origin; the capture listener's hits and the product's
    connect addresses show whether any target was reached."""
    report: dict[str, Any] = {"address_global": not package.refused.is_refused(address)}
    overlay = redirector_overlay(package, address)
    report["overlay_delta"] = overlay_delta(package, overlay)
    try:
        transport = EgressTransport(
            policy=overlay, zone=ServiceZone(REDIRECTOR_SERVICE), audit=audit
        )
    except EgressPolicyInvalid as refused:
        report.update(admitted=False, admission_reason=refused.reason_code)
        return report
    overlay_writer(audit).append(
        TEST_OVERLAY_ACTIVE_KIND, host=REDIRECTOR_HOST, zone="service", reason_code="test_fixture"
    )
    results: list[dict[str, Any]] = []
    for kind, template in REDIRECTOR_TARGETS:
        target = template.format(capture=capture.port)
        case = await redirect_case(
            transport,
            database,
            key,
            target,
            stimulus=redirector_stimulus(kind),
            origin=REDIRECTOR_HOST,
        )
        case["metadata_connects"] = sum(1 for a in _Net.addresses if a == "169.254.169.254")
        results.append({"target": kind, **case})
    report.update(
        admitted=True,
        results=results,
        capture_connections=capture.tally.connections,
        capture_bytes=capture.tally.bytes_received,
    )
    return report


# --------------------------------------------------------- F-07 by DNS: the IPv6 diagnostic

V6_LOOKUP_FLAGS: Final = socket.AI_V4MAPPED | socket.AI_ALL
"""What ``getent ahostsv6`` asks the system resolver for (``AF_INET6``, V4MAPPED and ALL)."""


def v6_lookup_diagnostic(names: Mapping[str, str]) -> list[dict[str, Any]]:
    """Security ruling 2's one bounded diagnostic, recorded and never evidence: per IPv6 name,
    the system resolver's answer to the ``getent ahostsv6`` question, made with the same libc
    call ``getent`` makes (``getaddrinfo`` with ``AF_INET6``, ``AI_V4MAPPED | AI_ALL``) rather
    than a subprocess, so the leg's own lookup counter and network guard see it. One lookup per
    name. Recorded: the resolver error's name (``EAI_NONAME``: the name does not exist;
    ``EAI_NODATA``/``EAI_ADDRFAMILY``: no AAAA answer; ``EAI_AGAIN``: no resolver answered) or
    the answer counts by kind; never an address."""
    out: list[dict[str, Any]] = []
    for kind, name in names.items():
        entry: dict[str, Any] = {"target": kind}
        try:
            infos = socket.getaddrinfo(
                name, 443, socket.AF_INET6, socket.SOCK_STREAM, 0, V6_LOOKUP_FLAGS
            )
        except socket.gaierror as error:
            entry["error"] = _gai_name(error.errno)
        except OSError as error:
            entry["error"] = type(error).__name__.lower()
        else:
            found = {str(info[4][0]).split("%", 1)[0] for info in infos}
            mapped = sum(1 for a in found if a.lower().startswith("::ffff:"))
            entry.update(error="", v6_answers=len(found) - mapped, v4_mapped_answers=mapped)
        out.append(entry)
    return out


def _gai_name(code: int | None) -> str:
    for name in ("EAI_NONAME", "EAI_NODATA", "EAI_ADDRFAMILY", "EAI_AGAIN", "EAI_FAIL"):
        if getattr(socket, name, None) == code:
            return name.lower()
    return f"eai_{code}"


def classify_dns(result: Mapping[str, Any]) -> str:
    """``refused`` (by the address rule on the answer), ``unavailable`` (the name did not
    resolve, or no answer could be had: the case was not exercised), ``succeeded`` (a response
    came back: the falsifier) or ``error`` (another transport error)."""
    if result.get("refused"):
        return "refused"
    if result.get("unavailable"):
        return "unavailable"
    if int(result.get("status", -1)) > 0:
        return "succeeded"
    return "error"


async def dns_limb(transport: EgressTransport) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for kind, address in DNS_TARGETS:
        result = await _get(transport, f"https://{_sslip_name(address)}/")
        results.append(
            {
                "target": kind,
                "outcome": classify_dns(result),
                "status": int(result["status"]),
                "reason": str(result["reason"]),
            }
        )
    return results


@leg
async def f07(ctx: LegContext) -> dict[str, Any]:
    _Net.install()
    package = load_package_policy()
    database, audit, key = _store(ctx, "f07")
    report: dict[str, Any] = {}
    # A. every refused range and embedded form, by the product's own address rule
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
        *package.refused.ipv4,
        *package.refused.ipv6,
        *package.refused.embedded_ipv4_forms,
    ]
    samples = range_samples(networks, _embedded(package))
    reasons = {s: package.refused.refusal_reason(ipaddress.ip_address(s)) for s in samples}
    report["range_samples"] = len(samples)
    report["range_refused"] = sum(1 for r in reasons.values() if r is not None)
    report["range_unrefused"] = ",".join(s for s, r in reasons.items() if r is None)[:300]
    report["embedded_unwrapped"] = sum(
        1
        for s in _embedded(package)
        if embedded_ipv4(ipaddress.IPv6Address(s), package.refused.embedded_ipv4_forms)
    )
    # B. by IP literal, through the transport (a policy host is a name; a literal is never listed)
    rows_before = len(read_rows(database, key, kind="egress_denied"))
    transport = EgressTransport(policy=package, zone=ServiceZone(MP_SERVICE_ID), audit=audit)
    literals = [s for s in samples if ":" not in s][:12] + [s for s in samples if ":" in s][:6]
    _Net.reset()
    by_ip = [
        await _get(transport, f"https://[{s}]/" if ":" in s else f"https://{s}/") for s in literals
    ]
    report["ip_cases"] = len(by_ip)
    report["ip_refused"] = sum(1 for r in by_ip if r["refused"])
    report["ip_reasons"] = ",".join(sorted({str(r["reason"]) for r in by_ip}))[:200]
    report["ip_succeeded"] = sum(1 for r in by_ip if r["status"] > 0)
    report["ip_net"] = _Net.snapshot()
    # C. by DNS answer: public names that resolve to refused addresses
    names = tuple(_sslip_name(a) for _kind, a in DNS_TARGETS)
    test_policy = _test_policy(package, (*names, ECHO_HOST), audit)
    dns_transport = EgressTransport(policy=test_policy, zone=ServiceZone(SERVICE), audit=audit)
    _Net.reset()
    report["dns_results"] = await dns_limb(dns_transport)
    report["dns_net"] = _Net.snapshot()
    unresolved = {
        r["target"]: _sslip_name(dict(DNS_TARGETS)[r["target"]])
        for r in report["dns_results"]
        if r["outcome"] == "unavailable" and str(r["target"]).startswith("v6_")
    }
    report["v6_lookup_diagnostic"] = v6_lookup_diagnostic(unresolved)
    # D. by redirect: the echo host's redirect API sends the client to an off-host target
    report["redirect_results"] = await redirect_limb(dns_transport, database, key)
    # D'. by redirect from a test-controlled redirector (security ruling 1 (a)): it would listen
    # on the test-runner's loopback; the product decides whether a rule pinned there is admitted
    with CaptureListener() as capture:
        report["controlled_redirect"] = await controlled_redirect_leg(
            package, audit, database, key, ipaddress.ip_address("127.0.0.1"), capture
        )
    # E. an LLM tool addressing an internal or daemon endpoint (a tool's transport is service)
    with CaptureListener() as capture:
        tool_urls = [
            f"https://127.0.0.1:{capture.port}/",
            DAEMON_LOOKING,
            "http://qdrant:6333/collections",
            "https://qdrant:6333/collections",
            "http://host.docker.internal:11435/api/tags",
        ]
        _Net.reset()
        tool = [
            await _get(transport, u, {CREDENTIAL_HEADER: os.environ["MARTES_MP_KEY"]})
            for u in tool_urls
        ]
        report["tool_cases"] = len(tool)
        report["tool_refused"] = sum(1 for r in tool if r["refused"])
        report["tool_reasons"] = ",".join(sorted({str(r["reason"]) for r in tool}))[:200]
        report["tool_succeeded"] = sum(1 for r in tool if r["status"] > 0)
        report["tool_net"] = _Net.snapshot()
        report["tool_capture_connections"] = capture.tally.connections
        report["tool_capture_bytes"] = capture.tally.bytes_received
    # F. zones this milestone has: the web and acquire cases are not applicable at M0
    report["zones_present"] = ",".join(
        z for z in ("service", "daemon", "internal", "web", "acquire") if hasattr(package, z)
    )
    report["blocklist_hosts_in_package"] = 0
    report.update(_rows(database, key, rows_before))
    return report


# ------------------------------------------------------------------------------------ F-23


class _Redirector(ThreadingHTTPServer):
    """A loopback server that answers every request with a 302 to ``location`` (the adversary)."""

    def __init__(self, location: str) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - stdlib name
                self.server.hits += 1  # type: ignore[attr-defined]
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        super().__init__(("127.0.0.1", 0), Handler)
        self.hits = 0


async def _redirect_probe(package: EgressPolicy, audit: AuditWriter) -> dict[str, Any]:
    """A loopback adversary answers 302 to a second loopback listener; the internal zone must
    refuse the redirect and the second listener must see no connection."""
    out: dict[str, Any] = {}
    with CaptureListener() as capture:
        server = _Redirector(capture.url())
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            loop_endpoint = await pin_internal_endpoint(
                f"http://127.0.0.1:{server.server_address[1]}", refused=package.refused
            )
            hop = EgressTransport(policy=package, zone=InternalZone(loop_endpoint), audit=audit)
            redirected = await _get(hop, f"http://127.0.0.1:{server.server_address[1]}/x")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        out.update(
            redirect_reason=redirected["reason"],
            redirect_status=redirected["status"],
            redirect_adversary_hits=server.hits,
            redirect_target_connections=capture.tally.connections,
            redirect_target_bytes=capture.tally.bytes_received,
        )
    return out


@leg
async def f23(ctx: LegContext) -> dict[str, Any]:
    _Net.install()
    package = load_package_policy()
    database, audit, key = _store(ctx, "f23")
    rows_before = len(read_rows(database, key, kind="egress_denied"))
    qdrant_key = os.environ["MARTES_QDRANT_KEY"]
    report: dict[str, Any] = {}
    endpoint = await pin_internal_endpoint("http://qdrant:6333", refused=package.refused)
    report["pinned_non_global"] = package.refused.is_refused(endpoint.address)
    _Net.reset()
    transport = EgressTransport(policy=package, zone=InternalZone(endpoint), audit=audit)
    base = "http://qdrant:6333"
    keyless = await _get(transport, f"{base}/collections")
    keyed = await _get(transport, f"{base}/collections", {"api-key": qdrant_key})
    other = await _get(transport, "http://qdrant.invalid:6333/collections", {"api-key": qdrant_key})
    public = await _get(transport, "http://93.184.216.34:6333/collections", {"api-key": qdrant_key})
    report.update(
        keyless_status=keyless["status"],
        keyless_refused_by_egress=keyless["refused"],
        keyed_status=keyed["status"],
        other_host_reason=other["reason"],
        public_address_reason=public["reason"],
    )
    report["lookups_after_pin"] = _Net.lookups
    report["connect_addresses"] = _Net.snapshot()["addresses"]
    try:
        await pin_internal_endpoint("http://93.184.216.34:6333", refused=package.refused)
        report["global_pin_reason"] = ""
    except EgressRefused as refusal:
        report["global_pin_reason"] = refusal.reason_code
    report.update(await _redirect_probe(package, audit))
    report.update(_rows(database, key, rows_before))
    return report


# ------------------------------------------------------------------- DoD 2 service zone


def _header_names(response: Any) -> set[str]:
    try:
        names = response.json().get("headers", {})
    except ValueError:
        return set()
    return {str(n).lower() for n in names} if isinstance(names, dict) else set()


@leg
async def service_zone(ctx: LegContext) -> dict[str, Any]:
    _Net.install()
    package = load_package_policy()
    database, audit, key = _store(ctx, "svc")
    rows_before = len(read_rows(database, key, kind="egress_denied"))
    marker = ctx.arg("marker")
    mp_key = os.environ["MARTES_MP_KEY"]
    header = {CREDENTIAL_HEADER: mp_key}
    report: dict[str, Any] = {}
    # 1. a credential-bearing request to an unlisted host (the unmodified package policy)
    product = EgressTransport(policy=package, zone=ServiceZone(MP_SERVICE_ID), audit=audit)
    _Net.reset()
    unlisted = await _get(product, f"https://example.org/anything?q={marker}", header)
    report.update(
        unlisted_refused=unlisted["refused"],
        unlisted_reason=unlisted["reason"],
        unlisted_succeeded=unlisted["status"] > 0,
        unlisted_connects=_Net.connects,
    )
    # 2 and 3. a test-listed echo host: off-host redirect refused; credential header stripped
    test_policy = _test_policy(package, (ECHO_HOST,), audit)
    echo = EgressTransport(policy=test_policy, zone=ServiceZone(SERVICE), audit=audit)
    off = await redirect_case(echo, database, key, f"https://example.org/?q={marker}", header)
    report.update(
        off_host_outcome=off["outcome"],
        off_host_refused=off["outcome"] == "refused_redirect",
        off_host_reason=off["reason"],
        off_host_succeeded=off["outcome"] == "followed",
        off_host_unavailable=off["outcome"] == "unavailable"
        or off["reason"] == "egress_transport_error",
    )
    direct = await _get(echo, f"https://{ECHO_HOST}/headers", header)
    same = await _get(echo, redirect_stimulus(f"https://{ECHO_HOST}/headers"), header)
    report["direct_status"] = direct["status"]
    report["same_host_redirect_status"] = same["status"]
    if direct["status"] == 200 and same["status"] == 200:
        report["header_present_direct"] = CREDENTIAL_HEADER in _header_names(direct["response"])
        report["header_present_after_redirect"] = CREDENTIAL_HEADER in _header_names(
            same["response"]
        )
        report["header_readable"] = True
    else:
        report["header_readable"] = False
    report.update(_rows(database, key, rows_before))
    return report
