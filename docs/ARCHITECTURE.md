# Insyte architecture

This document explains how Insyte is put together for contributors and
operators: what each part does, how a scan moves through the system, and
where the safety boundaries sit. The README is the user-facing overview;
this file goes one level deeper and names the code that owns each stage.

Insyte is a passive exposure intelligence platform. It correlates publicly
observable infrastructure, URLs, APIs, JavaScript, certificates,
technologies, cloud assets, historical observations, and indexed exposures
into one evidence-backed attack-surface graph. It collects and correlates
intelligence; it does not exploit, brute force, fuzz, or port scan.

## System overview

```text
Browser
  |
  v
Frontend (TanStack Start / React, SSR)          :5173 -> :3000
  |  REST / JSON
  v
FastAPI API (auth, routing, reports, validation) :8000
  |                    |
  v                    v
PostgreSQL 16          Redis 7
(JSONB, UUID)          (cache, Celery broker and results backend)
                       |
                       v
                 Celery worker(s)
                 scan orchestrator, dependency waves + threads
                       |
          +------------+-------------+
          v                          v
   29 intelligence modules    32 provider adapters
   (passive / web surface /   (Certificate Transparency, DNS,
    historical / external)     CVE, archives, OSINT, threat intel)
          +------------+-------------+
                       v
          SSRF-guarded HTTP client
          (resolve, validate, pin, fetch; GET/HEAD only, byte-capped)
                       |
                       v
          Correlation, confidence, graph, risk, CVE matching
                       |
                       v
          Report engine (PDF / Markdown / JSON)
```

The Docker Compose stack has six services: `postgres`, `redis`, `api`,
`worker`, `beat`, and `frontend`. PostgreSQL and Redis are internal only;
the API is published on port 8000 and the frontend on port 5173. Database
migrations run automatically when the API starts. Celery Beat dispatches
due scheduled scans and must run as exactly one replica, while scan
workers can be scaled out.

### Where the code lives

| Area | Path | Responsibility |
|---|---|---|
| API routes | `backend/app/api/routes/` | Auth, scans, scan data, reports, schedules, projects, credentials, settings, modules, health |
| Core | `backend/app/core/` | Configuration, crypto, target parsing, canonicalisation, record contracts, and the SSRF-guarded HTTP client under `core/net/` |
| Modules | `backend/app/modules/` | The 29 intelligence modules, the shared base class, and the registry |
| Providers | `backend/app/providers/` | Adapters for the 32 external data sources |
| Services | `backend/app/services/` | Scan orchestration and persistence, correlation, CVE matching, risk scoring, and report building |
| Workers | `backend/app/workers/` | Celery application, scan and report tasks, and worker liveness |
| Models | `backend/app/models/` | SQLAlchemy models and the shared enums for scan, module, and asset states |
| Frontend | `frontend/src/` | React routes, components, API client, and hooks |

The backend is Python 3.13 with FastAPI, SQLAlchemy 2.x, Pydantic 2, and
Alembic. Jobs run on Celery 5 with Redis 7, and state lives in PostgreSQL
16 using JSONB and native UUIDs. Collection uses httpx, dnspython,
cryptography, BeautifulSoup, and lxml. Reports are rendered with
ReportLab. The frontend is React 19 with TanStack Start, Router, and
Query, styled with Tailwind CSS v4.

### Collection modes

Two modes bound what a scan may collect, and every module declares which
modes it supports:

- **Passive Intelligence** uses Certificate Transparency, RDAP, passive
  DNS, archives, and public datasets, plus at most one read-only GET per
  well-known resource on the target itself (homepage, `robots.txt`,
  `sitemap.xml`, `.well-known/*`). It never crawls, brute forces, fuzzes,
  port scans, exploits, or repeats requests.
- **Web Surface Collection** adds an opt-in same-origin crawl of publicly
  linked pages and the JavaScript and CSS they reference, inside explicit
  page, URL, and file budgets. It still never sends POST, PUT, PATCH, or
  DELETE, submits forms, authenticates, brute forces, fuzzes, or port
  scans.

Both modes are strictly read-only. That property is enforced in the HTTP
client, not left to each module: only GET and HEAD exist on its public
surface.

## Scan lifecycle

A scan is a state machine over real per-module rows, so progress reflects
what actually happened rather than an index over a total. Scan statuses
are `queued`, `running`, `partial`, `completed`, `failed`, and
`cancelled`; each module row is `queued`, `running`, `completed`,
`failed`, or `skipped`.

1. **Request.** The client sends `POST /api/scans` with a `target`, a
   `mode`, and optionally a list of `modules`. The API validates and
   parses the target, resolves the requested modules (or the recommended
   set when none are named), creates a `queued` scan, and dispatches the
   `insyte.run_scan` task to Celery.
2. **Start.** A worker picks the task up, marks the scan `running`,
   records the collection limits in force, and loads the scan owner's
   decrypted per-account provider credentials for that scan. A user key
   overrides the deployment's environment default; keys are stored
   encrypted at rest and only a masked hint is ever shown in the UI.
3. **Plan.** The registry turns the requested modules and their declared
   dependencies into execution waves. A `ScanModule` row is created for
   every module up front, in `queued` state, so the UI can show the full
   plan before anything runs.
4. **Collect.** Waves run in order; modules inside one wave run
   concurrently in a bounded thread pool. Each module result is recorded
   as `completed`, `skipped`, or `failed` with an explicit reason, and
   scan progress advances by finished modules. A failed module never
   takes down the scan.
5. **Correlate.** Once collection finishes, the orchestrator folds every
   module output into one deduplicated asset graph, persists
   observations and intelligence records, scores findings, correlates
   detected technologies against CVEs, and computes the scan's exposure
   score and summary.
6. **Finish.** The final status is `cancelled` if cancellation was
   requested, `completed` when no module failed, `partial` when some but
   not all modules failed, and `failed` when every module failed. The
   scan records its completion time, duration, and 100% progress.
7. **Report.** Completed and partially completed scans can be exported as
   PDF, Markdown, or JSON. Reports are generated once, stored on the
   `insyte_reports` volume, and served from disk under a filename derived
   from a report UUID and a sanitised target slug.

Two backstops keep a scan from hanging forever. Each module has a
declared timeout enforced by the orchestrator, and the whole scan has a
soft wall-clock budget: if it is exceeded, remaining modules are skipped
with that reason recorded and the scan finalises as `partial` instead of
running into Celery's hard kill. Reads also reap orphaned scans that no
worker ever picked up, so the UI never shows a permanently scanning row
without explanation.

Cancellation is checked between waves. When cancellation is requested,
modules that have not run yet are marked `skipped` with the reason
`cancelled`, and the scan closes as `cancelled` after finalisation.

## Dependency-wave orchestration

Modules do not run in a fixed list order. Each module declares the other
modules it depends on, and `ModuleRegistry.execution_waves` in
`backend/app/modules/registry.py` topologically sorts the requested set
into waves: a wave is a set of modules whose dependencies are all
satisfied by earlier waves, so everything inside one wave can run
concurrently while dependent modules wait for their prerequisites.

Three details of the wave builder matter in practice:

- **A deselected dependency does not block the scan.** If the user turns
  off a module that another module depends on, the dependency is treated
  as already satisfied. The dependent module simply finds nothing for it
  in its upstream outputs and degrades through its own skip checks
  instead of the orchestrator refusing to run it.
- **Ordering inside a wave is stable.** Modules carry an `order` hint,
  and each wave is sorted by it, so progress display is deterministic
  even though execution is concurrent.
- **A dependency stall never drops modules silently.** If no remaining
  module is ready, for example because of a dependency cycle, the
  registry logs a warning and runs whatever is left in one final wave.

The registry is the single source of truth for which modules exist.
Modules are registered with lazy factories and imported only when first
requested, so one broken optional module cannot take the whole registry
down; it logs a load failure and the rest still run.

### Running a wave

The orchestrator in `backend/app/services/scan/orchestrator.py` runs one
wave at a time in a bounded thread pool, at most six modules at once.
Threads fit this workload because modules are I/O-bound: they block on
HTTP round trips, DNS lookups, and provider calls, and every collaborator
they use is synchronous.

Each module's declared `timeout` is enforced by the orchestrator, not by
the module. A module that overruns its budget is abandoned and recorded
as `failed` with the reason, and the wave and the scan move on; its late
output is discarded. Threads cannot be killed, so the abandoned thread
may keep running in the background, but it cannot block scan progress.
A module with no usable declared timeout falls back to the deployment's
module time limit setting.

Progress and results are written by the orchestrator's main thread after
each wave. Modules never touch the database session: SQLAlchemy sessions
are not thread-safe, and a module that could write to the database could
also corrupt a scan. Log events from module threads go through a
thread-safe queue that the main thread drains and persists, and
cancellation checks use a short-lived, session-free connection.

## The module contract

Every intelligence module subclasses `IntelligenceModule` in
`backend/app/modules/base.py` and declares its behaviour as class
attributes:

| Declaration | Meaning |
|---|---|
| `id`, `name`, `description`, `category`, `version` | Stable machine ID (also the `scan_modules.module_id` value), display name, and grouping |
| `mode_support` | Which collection modes the module can run in; outside them it skips with a reason |
| `input_types` | Target types it can act on (domain, IPv4, IPv6) |
| `dependencies` | Module IDs that must run first; these become the execution waves |
| `providers` | External providers it consults, used to show which sources feed the module |
| `requires_api_key` | True when the module is useless without a configured credential; it then skips with a clear reason |
| `timeout` | Time budget in seconds, enforced by the orchestrator |
| `recommended` | Whether the module is in the default recommended set |
| `order` | Ordering hint within a wave, for stable progress display |

A subclass implements one method, `execute(ctx)`, and returns a
`ModuleOutput`. The base class `run` wrapper owns the lifecycle around
it: it checks the skip conditions first (wrong mode, wrong target type,
no configured key for a key-gated module, or a prerequisite that did not
run), times the execution, logs start and completion, and converts any
exception into a well-formed failed output. The orchestrator therefore
never has to reason about partial results from a module that raised.
Cancellation is the one exception that propagates, so a cancelled scan
stops promptly.

### What a module receives

`ModuleContext` is everything a module is given, and nothing more:

- the scan ID, parsed target, active mode, and collection limits (page,
  URL, JavaScript file, sitemap, subdomain, and historical URL budgets,
  plus HTTP timeout, redirect, and concurrency limits);
- `upstream`, the outputs of modules that already ran, keyed by module
  ID, with accessors such as `output_of`, `data_of`, `known_hosts`,
  `known_ips`, `known_urls`, `html_bodies`, `javascript_bodies`, and
  `response_headers`, so dependent modules read earlier findings without
  reaching into each other's internals;
- `http`, the SSRF-guarded client, which is the only egress a module may
  use;
- a cancellation check modules call between expensive steps, and a log
  sink whose events the UI shows verbatim.

Page bodies are passed in memory between modules rather than
round-tripped through the database, so HTML parsed by several modules is
fetched once. A module that needs live page content can ask the context
why the web fetch produced nothing and skip honestly instead of
reporting a clean empty result.

### What a module returns

`ModuleOutput`, defined with the other record types in
`backend/app/core/contracts.py`, is a bundle of optional collections; a
module fills only what it knows about. It can carry observations,
assets, relationships, findings, technologies, DNS records,
certificates, URLs, API endpoints, JavaScript records, artifacts,
historical events, and exposures, plus a structured `data` summary for
the UI, per-provider status rows, errors, metrics, and a `skip_reason`.

Two conventions keep results honest:

- **Errors do not by themselves mean failure.** A module that reached
  four of five providers succeeded partially, and saying so is more
  useful than a binary verdict. The `success` flag and the error list
  are separate for exactly this reason.
- **Provider failures are isolated and visible.** The `gather` helper
  queries every declared provider that answers an intent; each
  provider's failure is captured as a status row, so the UI can say a
  source was unavailable and the scan continued instead of dropping it
  silently. A provider without a key reports itself unavailable the same
  way, which is why the platform works with zero API keys.

Modules also deduplicate their own observations before returning, so one
provider reporting the same host twice collapses early. Cross-source and
cross-module merging is deliberately left to the correlation stage.

## SSRF-guarded HTTP client

Insyte's job is to fetch URLs that a scan target controls, which makes
server-side request forgery the platform's single largest risk: a hostile
target only has to reference a cloud metadata address in its homepage, or
redirect the collector to a loopback service, and an unguarded crawler
will reach into the infrastructure running it. The defence is one HTTP
client that everything must use, split into a policy module and a client:

- `backend/app/core/net/ssrf.py` decides what Insyte is allowed to
  connect to.
- `backend/app/core/net/client.py` (`SafeHttpClient`) is the only client
  modules and providers may use, reached through `ModuleContext.http`.

The policy is deny-by-default and applies at three points: before DNS,
after DNS, and again on every redirect hop.

### Before DNS: URL shape

`validate_url` checks the URL itself before any name is resolved:

- only `http` and `https` schemes, no embedded credentials, a host must
  be present, and the URL is length-capped with control characters
  refused;
- the port must be in a small permitted set (80, 443, 8000, 8080, 8443,
  3000, 5000), so even a public host cannot be used to reach a service
  port such as a cache or database port through the collector;
- hostnames that name local or infrastructure hosts are refused,
  including `localhost`, cloud metadata names, Kubernetes service names,
  and Insyte's own Compose service names (`postgres`, `redis`, `api`,
  `worker`, and their container names), plus private-namespace suffixes
  such as `.local`, `.internal`, `.lan`, and `.svc`, and any extra
  hostnames the operator lists in `BLOCKED_HOSTS`;
- obfuscated numeric host forms (bare integers, hex, non-standard dotted
  forms) are refused, because they only ever appear in bypass attempts;
- an IP literal is range-checked immediately, before it can be used.

### After DNS: resolve once, validate every answer, pin

`resolve_and_validate` resolves the hostname once, with a hard deadline
(`DNS_RESOLVE_TIMEOUT`, 8 seconds by default) so a broken or hostile
resolver cannot wedge a scan. Every address in the answer set must pass
the policy, not just the one that will be used: a name that resolves to
both a public and a private address is refused outright, because which
answer a later re-resolution returns is not under Insyte's control.

Refused address space covers loopback, RFC1918 private ranges,
carrier-grade NAT, link-local (including cloud instance metadata),
multicast, reserved, documentation, and benchmarking ranges, and the
IPv6 equivalents: unique local, link-local, multicast, documentation,
discard-only, and the NAT64 well-known prefix `64:ff9b::/96`. IPv6 forms
that embed an IPv4 address (IPv4-mapped, 6to4, Teredo) are unwrapped and
the embedded address is checked too, so a private IPv4 address cannot
be smuggled past an IPv6-only check. A final catch-all refuses anything
the standard library classifies as private, loopback, link-local,
multicast, reserved, or unspecified.

The request is then pinned to one validated address, preferring IPv4.
The URL handed to httpx carries the literal IP, while the real hostname
travels in the `Host` header and as the TLS SNI value, so virtual
hosting and certificate verification still work. Pinning is what closes
the DNS-rebinding window: the name is resolved once, validated, and the
socket connects to that exact address rather than re-resolving.

Keep-alive is disabled for the same reason. Connection pools are keyed
by origin, which after pinning is the IP, so a pooled connection could
be reused for a request whose SNI differs from the one it was
established with, quietly skipping the certificate check for that
hostname. A fresh handshake per request removes that class of bug.

### Redirects: revalidated hop by hop

Redirects are followed manually, never by httpx's automatic handling,
because an automatic follow would resolve and connect to the new
location without consulting the policy. Each hop's URL goes through the
full before-DNS and after-DNS validation from scratch, resolved against
the hostname URL rather than the pinned-IP URL, so a public URL that
redirects into a private range is stopped at the hop. The chain is
capped (`HTTP_MAX_REDIRECTS`, 3 by default), redirect loops are refused,
and the validated chain is recorded on the response.

### Read-only, byte-capped, and credential-safe

- **Read-only by type.** Only GET and HEAD exist on the client's public
  surface. There is no code path that can POST, PUT, PATCH, or DELETE
  against a target, so the low-impact collection claim is enforced by
  the API shape rather than by convention.
- **Byte ceilings.** Responses are streamed and counted as they arrive,
  with a hard cap per content type (5 MiB generally, 3 MiB for HTML,
  4 MiB for JavaScript, 1 MiB for CSS by default). A hostile target
  cannot exhaust a worker with an endless body, whether or not it sends
  an honest `Content-Length`. Truncation is flagged on the response
  instead of hidden. Only textual content types are read as bodies;
  anything else is fetched for headers and status only.
- **Bounded concurrency and time.** A semaphore caps concurrent outbound
  requests (`HTTP_MAX_CONCURRENCY`, 6 by default), and connect, read,
  and total timeouts bound every request.
- **No credentials to targets.** Target collection strips
  `Authorization`, `Cookie`, and API-key headers, and refuses header
  values containing line breaks. Fetching a third-party intelligence API
  is a separate entry point, `provider_get`, because provider URLs are
  built by Insyte from fixed templates and authenticating to them is
  safe. Keeping the two paths distinct means no edit to a collection
  module can accidentally gain the ability to send secrets to a target.
  The SSRF policy applies in full on both paths.
- **Honest errors.** A policy refusal raises `SSRFBlocked` with a reason
  that is safe to show a user: it names the policy that fired, never
  internal topology. Transport failures raise a distinct `HttpError`,
  so callers can report "refused by policy" differently from "the target
  did not answer". The full policy is also exposed as a machine-readable
  summary through the API, so the UI can state exactly what Insyte will
  and will not connect to.

One escape hatch exists: `ALLOW_PRIVATE_TARGETS` disables the address
checks so the test suite can point the collector at a loopback fixture
server. It defaults to false and must stay false in any real deployment.

## Correlation, confidence, and CVE matching

Collection produces claims; correlation decides what Insyte actually
believes. It runs once per scan, after every module has finished, in
`backend/app/services/correlation/` and `backend/app/services/cve/`.
Nothing in this stage writes to the database directly: it produces
in-memory records that the scan persistence layer turns into rows inside
one transaction.

### Merging: one asset per identity

Merging happens at two levels. Inside a module, `merge_observations`
folds that module's provider observations into deduplicated assets, so a
module's own output is already clean. After the scan,
`build_graph` does the same across every module: the same subdomain
found by subdomain intelligence from Certificate Transparency and
referenced independently by JavaScript intelligence from a `fetch()`
call becomes one asset with both sources attached, not two assets.

Identity is the pair of asset type and a hash of the normalised value,
so spelling variants of the same host collapse. Both direct asset
records and raw observations converge into the same merged shape, so a
graph consumer never needs to know which path an asset arrived by. Each
merged asset keeps:

- every source that reported it (provenance), with per-source evidence;
- first-seen and last-seen timestamps across all observations, and a
  combined status that prefers a current observation over a historical
  one;
- merged attributes, where the highest-confidence observation wins each
  key, plus source and observation counts;
- whether it is the target itself and whether it is in scope for the
  target's registrable domain.

Relationships modules emitted as value-based records are resolved into
edges between concrete merged assets. Edges whose endpoints did not
survive merging are dropped, duplicate edges merge their sources and
keep the highest confidence, and the target-to-subdomain edges are
derived centrally so every module does not have to remember to emit
them. The result is the attack-surface graph: domains, subdomains, IPs,
ASNs, certificates, technologies, URLs, APIs, and JavaScript artifacts
linked with typed relationships.

### Confidence: how sure is this real?

Confidence answers "how sure is Insyte this is real?", independently of
severity. A missing security header is high-confidence and low-severity;
a secret-shaped string in a minified bundle may be high-severity and
only medium-confidence. Collapsing the two into one number is how recon
tooling ends up crying wolf or missing real findings, so they are scored
separately and only combined later, in the exposure score.

Each observation votes with its base confidence, tempered three ways
before votes combine:

- **Source reliability.** Each provider carries a reliability rating;
  an unknown source defaults to a middling value. A less reliable source
  asserting certainty is not treated as certain.
- **Source-kind ceiling.** The kind of evidence caps how confident one
  source alone can make Insyte: web-surface evidence up to 98, passive
  up to 96, external up to 92, historical up to 85, and derived up to 80.
  A single archive hit is real evidence, but weaker than a live fetch.
- **Staleness.** Purely historical evidence decays by a few points per
  year since it was last seen, down to a floor, unless something recent
  corroborates it.

Votes then combine with diminishing returns: each additional source
narrows the residual uncertainty rather than adding linearly, so the
fourth confirming source moves the score far less than the second.
Corroboration alone tops out at 99; 100 is reserved for something
observed directly and strongly, such as a live TLS handshake. The final
0-100 score is what the UI shows per asset, alongside its sources.

Findings are scored separately into the scan's Exposure Score (0-100)
from severity, confidence, exposure level, asset importance, and
corroboration, through a saturating curve so one overwhelming category
cannot force every scan to 100. The Exposure Score is intentionally
distinct from CVSS, which is reproduced verbatim from its source and
never recomputed.

### CVE matching: version evidence or it is a lead

The governing rule is that a CVE is never reported against a technology
merely because the product family was detected. The pipeline in
`backend/app/services/cve/correlator.py` runs per detected technology:

```text
detected technology (normalised name, version, version confidence)
  -> CPE 2.3 vendor:product mapping, when the product is known
  -> NVD lookup by product configuration, or keyword search as fallback
  -> match scoring against NVD's affected version ranges
  -> EPSS batch lookup (exploit probability and percentile)
  -> CISA KEV catalogue membership (known exploited, dates)
  -> CVE rows carrying match confidence and a definitive flag
```

Details that keep the output honest:

- **Known products match by configuration, not free text.** A curated
  table in `services/cve/cpe.py` maps detected technologies to CPE
  vendor:product pairs, and NVD is queried by product so results match
  the vulnerable configurations NVD records. An unmapped technology
  falls back to keyword search, which is weaker evidence and scored
  accordingly; Insyte never fabricates a CPE string for a product it
  does not know.
- **`definitive` requires confident version evidence.** A match is only
  definitive when the detected version clears the configurable floor
  (`CVE_MIN_VERSION_CONFIDENCE`, 70 by default) and falls inside an
  affected range NVD recorded, or the CVE applies to all versions.
  Keyword matches and low-confidence versions are still recorded, but
  labelled "potentially affected: version confidence insufficient for
  definitive mapping" everywhere they are displayed.
- **Keyword hits are gated.** When a versioned technology is matched by
  keyword, hits are kept only if the CVE's own vulnerable configurations
  name that technology, so a product is not credited with CVEs that
  merely mention it in a reference URL. Dropped candidates are counted
  and surfaced in the summary rather than hidden.
- **The pass is bounded.** At most 25 technologies per scan are checked,
  prioritised by version confidence, because NVD's unauthenticated rate
  limit makes an unbounded pass impractical. Truncation is logged and
  reported in the summary, and the no-version keyword fallback is capped
  per technology so one unmapped library cannot flood the CVE list.
- **Context is layered, not merged.** Each row keeps the CVSS score,
  severity, and vector from NVD, the EPSS probability and percentile,
  KEV membership with its added and due dates, the affected range, and
  the version evidence behind the match (detected version, its
  confidence and source, and how the match was made), so a reader can
  judge a row without trusting the flag alone.

CVE correlation can be switched off with `CVE_LOOKUP_ENABLED`. When it
runs, definitive and potential matches, known-exploited count, and the
highest CVSS score are summarised on the scan, with technologies whose
CVEs came only from the weak keyword fallback named explicitly as leads,
not findings.
