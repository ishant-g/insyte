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
