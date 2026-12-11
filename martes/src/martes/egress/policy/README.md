# Egress policy data format

Package-coded policy values for the egress component live in this directory as
data files. The egress code reads them; the configuration component's protected
set refers to them by file name and key. No layer of configuration may remove or
loosen any key described here; a site layer may extend only the keys marked
"site may extend".

All files are UTF-8 JSON objects. Every file carries `"schema"` (the format id
and version, given below) and `"version"` (an integer, bumped on any change).
Unknown keys are an error. A missing, unreadable or invalid file fails closed.

## `refused_addresses.json` — schema `martes.egress.refused-addresses/1`

The refused address set. An address is refused if it falls in any listed range,
or if `ipaddress` reports `is_global` false. The listed ranges are the
authority and are checked first: `is_global` alone is not sufficient, because it
reports several special-purpose and multicast ranges as global.

| Key | Type | Meaning |
|---|---|---|
| `iana_checked_on` | date string | When the ranges were last compared with the IANA special-purpose registries |
| `sources` | list of `{label, url, date}` | Registry pages consulted |
| `ipv4` | list of CIDR strings | Refused IPv4 ranges |
| `ipv6` | list of CIDR strings | Refused IPv6 ranges |
| `embedded_ipv4_forms` | list of CIDR strings | IPv6 forms that embed an IPv4 address: the embedded address is unwrapped and re-checked against `ipv4` |
| `site_may_extend` | `true` | The site layer may add ranges, never remove them |

The design's minimum contents (the shipped file adds the special-purpose rows
from the 2026-11-27 IANA comparison and cites the
multicast registries for 224.0.0.0/4 and ff00::/8):

- IPv4: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15,
  198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255/32.
- IPv6: ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8, 2001:db8::/32, 100::/64.
- Embedded forms: ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, 2001::/32.

## `zones.json` — schema `martes.egress.zones/2`

One object under `zones`, keyed by zone name. Zone names come from the closed
set `service`, `daemon`, `web`, `acquire` and `internal`; adding or removing a
zone is a protected-set change. The loader refuses any other set of names, and
it requires the file's key set to equal the code's closed set exactly: the five
zones land together, never partially — a partial landing is a loader refusal
(fail closed), not a half-honoured policy. The file holds all five since M2
(`web` and `acquire` arrived with the M2 egress build).

Keys per zone:

| Key | Type | Meaning |
|---|---|---|
| `credentials` | `"host_listed"` or `"none"` | `host_listed`: a credential-bearing request is refused unless its host is in that service's list. `none`: no credential header is ever attached |
| `hosts` | map service-id → list of host names, or `null` | Fixed hosts per service. `service` only (Materials Project, the listed OPTIMADE providers, Crossref, OpenAlex, Unpaywall, arXiv). `null` for other zones |
| `url_source` | `"fixed"`, `"search_provider_same_run"`, `"resolver_for_doi"`, `"pinned_internal"`, `"pinned_daemon"` | Where an admissible URL may come from |
| `redirects` | `"refused"`, `"same_host_only"`, `"rechecked_per_hop"` | Redirect rule. Credential headers are stripped on any redirect |
| `dns_check` | boolean | DNS answers checked against `refused_addresses.json` and pinned. `false` only for `daemon` |
| `blocklist` | boolean | The blocklist applies. Site may extend the blocklist, never shrink it |
| `max_response_bytes` | integer | Size cap |
| `timeout_seconds` | number | Time cap |
| `rate_limit_per_host_per_minute` | integer or `null` | Per-host rate limit |
| `robots` | boolean | Robots rules honoured |

Each M2 zone's code implements one fixed set of semantics, and the loader
refuses a file that asks for anything else (fail closed, rather than
half-honoured):

| Zone | `credentials` | `hosts` | `url_source` | `redirects` | `dns_check` | `blocklist` | `robots` |
|---|---|---|---|---|---|---|---|
| `service` | `host_listed` | map | `fixed` | `same_host_only` | `true` | `false` | `false` |
| `daemon` | `none` | `null` | `pinned_daemon` | `refused` | `false` | `false` | `false` |
| `internal` | `host_listed` | `null` | `pinned_internal` | `refused` | `true` | `false` | `false` |
| `web` | `none` | `null` | `search_provider_same_run` | `rechecked_per_hop` | `true` | `true` | `true` |
| `acquire` | `none` | `null` | `resolver_for_doi` | `rechecked_per_hop` | `true` | `true` | `true` |

- `web`/`acquire` carry no credential of any kind (no header, no cookie, no
  `Referer`), honour robots on every fetch and every redirect hop, and admit a
  URL only on provenance: `web` from this run's provider-result set (in-run
  state, never persisted), `acquire` from a resolver answer for that DOI. Each
  redirect hop is a new origin under the same rule, re-checked against the
  refused set, the blocklist and robots.
- The `service` hosts in the file gain the M2 service ids `crossref`,
  `openalex`, `arxiv` (the arXiv API host `export.arxiv.org`) and `search`
  (`api.search.brave.com`; the provider's results feed `web`-zone page fetches,
  while the search API call itself stays a `service`-zone call under the
  provider's terms and is not robots-scoped).
- The provider's *results* feed `web`-zone page fetches; the search API call
  itself is a `service`-zone call under the provider's terms and is not
  robots-scoped.

- `service` hosts are exact lowercase DNS names (no IP literal, no wildcard). A
  host from this file admits `https` on port 443, method `GET`, any path. A host
  whose name or parent domain matches the package's refused-host digests (the
  public echo services used only by the proving runner) is refused.
- `internal` (`pinned_internal`): the one endpoint the caller passes, resolved
  once; every answer must be a non-global address (in the refused set), and one
  is pinned. `host_listed` here means a credential reaches only that pinned host.

### Robots conformance

The `robots` flag on the `web` and `acquire` zones is honoured on every fetch and
every redirect hop. The rule is decided by **martes's own robots module**
(`martes/src/martes/egress/robots.py`), which applies RFC 9309 § 2.2.1–§ 2.2.3
over a parse of its own: group selection and merging (§ 2.2.1), longest-match
selection with an `Allow` winning a tie (§ 2.2.2), and the `*` and `$` special
characters (§ 2.2.3). No standard-library parser is in that decision path, so
the robots decision does not depend on which 3.x interpreter runs it.

The Python standard library is **not** the robots compliance authority on this
runtime. The robots ruling names `urllib.robotparser` as meeting RFC 9309 for
every case tested; that sentence was verified on CPython 3.14.7, not on the
interpreter this project pins (3.12), where that parser percent-encodes `*` and
`$` and matches by plain prefix, so a rule written with either wildcard does not
match. The sentence is withdrawn by
`the run record`
(sha `4f83cfd8…`), recorded beside the ruling, whose bytes are unchanged. The
plan constraint that sentence rested on is withdrawn the same way, by a delta
note beside the plan —
`the plan record`
(sha `2e78588d…`). That note carries a correction of its own, recorded beside it
as `the plan erratum`,
which fixes a claim the note made about its own citations. It is a live record
rather than a frozen one — its content moved as the run continued — so it is
cited by path here, not by a sha that would go stale. The frozen plan's bytes
are unchanged too.

**The dependency surface got smaller, not larger.** No third-party parser was
introduced: the product brings no parser dependency at all, the standard
library's parser is not relied on, and `httpx2` stays the only transport. Any
future third-party parser would be a recorded dependency change, not a silent
swap.

All cited paths are run evidence and are git-ignored, not shipped files.

## `rate_budgets.json` — schema `martes.egress.rate-budgets/1`

Per-service fetch pacing for the `web`/`acquire` zones, beside the per-host
rate limits a zone already carries. Package-coded, like the zones: no layer of
configuration may loosen a budget, and the site layer may not extend the file.

The budget unit is the **service**, not the hostname: every host in a group
draws on one budget across zones and processes. The shipped file carries one
group, `arxiv` (the arXiv terms of use: no more than one request every three
seconds, and one connection at a time, counted across the API host
`export.arxiv.org` and the PDF host `arxiv.org` — two host keys drawing one
budget cannot be read as two allotments):

| Key | Type | Meaning |
|---|---|---|
| `hosts` | list of host names | The group members; the budget spans `service` and `acquire` zones equally |
| `min_interval_seconds` | number ≥ 0 | Minimum spacing measured **from the completion of one request to the start of the next** (stricter than start-to-start) |
| `max_concurrency` | integer ≥ 1 | At most this many requests of the group in flight, across threads and coroutines |
| `scope` | `"machine"` | Where the accounting lives |

**`scope: "machine"` — what it covers, and what it cannot.** The budget state
lives in one lock-guarded file under the 0700 data directory, so the interval
and the single-connection rule hold across every martes process on one machine.
The arXiv terms count every machine the operator controls: martes cannot
observe another host, so running two martes instances on different machines
against arXiv concurrently breaches those terms — that part is the operator's
to avoid, and this disclosure, not a claim of compliance.

## `daemon_binding.json` — schema `martes.egress.daemon-binding/1`

The `daemon` zone's endpoint rule and its path-and-model binding. Model tags
are never written here: the binding names role classes, and the role registry
supplies the tag.

| Key | Type | Meaning |
|---|---|---|
| `endpoint_rule` | object | `{ "bare_host": "loopback", "container_profile": "host_gateway_pinned", "never": "global_address" }` |
| `strip_headers` | list of header names | Always removed (at least `Authorization`) |
| `paths` | map path → binding | Every path not listed is refused (pull, create, copy, delete, push, show, generate and the rest) |

Each `paths` entry:

| Key | Type | Meaning |
|---|---|---|
| `role_classes` | list of `"remote"`, `"classifier"`, `"embedding"`, or `[]` | Which roles' tags may be sent on this path. `[]`: the path carries no model (`/api/tags`, `/api/version`) |
| `body_allowed` | boolean | `false` for paths with no body |
| `pass_required` | `"GatePass_or_StructuredInputPass_or_RenderPass_or_DocumentPass"`, `"GatePass_or_StructuredInputPass_or_RenderPass"`, `"GatePass_or_StructuredInputPass"`, or `"none"` | Pass that must be in the call context, else `GatePassMissing`. Every pass label means "a pass of a designed kind"; the older two- and three-kind labels are still accepted |

The five bindings (v4):

| Path | `role_classes` | `pass_required` |
|---|---|---|
| `/v1/chat/completions` | `["remote"]` | `GatePass_or_StructuredInputPass_or_RenderPass_or_DocumentPass` |
| `/v1/systemone` | `["classifier"]` | `none` |
| `/api/embed` | `["embedding"]` | `none` |
| `/api/tags`, `/api/version` | `[]` | `none` |

A path with `body_allowed: true` admits `POST` only, and its JSON body must name
a `model`; a path with `body_allowed: false` admits `GET` only, with no body. A
query string is refused on every path. A tag on a path not bound to it is
refused; a tag not in the role registry is refused; redirects are refused;
counters are kept per path and model.
