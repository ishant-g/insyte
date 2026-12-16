# Provider setup guide

Insyte works with zero API keys. Every external provider is optional: a
provider without a key reports itself unavailable and the scan continues,
and a module that would be useless without a key skips visibly with a
reason instead of pretending to succeed.

Adding keys improves coverage. This guide explains, for each key-gated
provider, where to get a key, what the free tier gives you, the exact
environment variable name, and what the provider adds to a scan.

Keys can be supplied in two ways:

- **Deployment-wide:** set the environment variable in `.env` (copy
  `.env.example` to `.env` first). This is the default for every account
  on the deployment.
- **Per account:** save the key under **Settings → Credentials** in the
  UI. Per-account keys are encrypted at rest, and a user key overrides
  the deployment's environment default for that user's scans.

Never commit `.env` or a real key to git. `.env` is ignored by
`.gitignore`; only `.env.example` (with blank values) is committed.

## Key-gated providers

| Provider ID | Name | Environment variable(s) | Free tier |
|---|---|---|---|
| `virustotal` | VirusTotal | `VIRUSTOTAL_API_KEY` | Free public API, rate-limited |
| `shodan` | Shodan | `SHODAN_API_KEY` | Free membership covers host lookups |
| `censys` | Censys | `CENSYS_API_ID` + `CENSYS_API_SECRET` | 250 queries/month |
| `securitytrails` | SecurityTrails | `SECURITYTRAILS_API_KEY` | 50 queries/month |
| `github` | GitHub | `GITHUB_TOKEN` | Free read-only personal access token |
| `abuseipdb` | AbuseIPDB | `ABUSEIPDB_API_KEY` | 1,000 checks/day |
| `chaos` | ProjectDiscovery Chaos | `CHAOS_API_KEY` | Generous free subdomain quota |
| `opencorporates` | OpenCorporates | `OPENCORPORATES_API_TOKEN` | Free registration token |
| `grayhatwarfare` | GrayhatWarfare | `GRAYHATWARFARE_API_KEY` | Free "Registered" tier |
| `hibp` | Have I Been Pwned | `HIBP_API_KEY` | Paid only |
| `hunterio` | Hunter.io | `HUNTER_API_KEY` | 25 searches/month |
| `google_cse` | Google Programmable Search | `GOOGLE_CSE_API_KEY` + `GOOGLE_CSE_CX` | 100 queries/day |

Two modules are gated on keys and skip without them:

- `email_osint` requires Hunter.io and/or Have I Been Pwned.
- `google_dorking` requires both Google Programmable Search values.

Every other key-gated provider feeds data into modules that also run
without it, so adding a key deepens those modules rather than switching
them on.

### VirusTotal (`virustotal`)

- **Get a key:** create a free account at
  [virustotal.com](https://virustotal.com) and copy the API key from
  your profile.
- **Environment variable:** `VIRUSTOTAL_API_KEY`
- **Free tier:** free public API, rate-limited. Insyte paces requests
  for this tier, so expect this provider to be slower than the others.
- **What it adds:** domain relationship data — observed subdomains,
  resolutions, and historical certificates.

### Shodan (`shodan`)

- **Get a key:** create an account at [shodan.io](https://shodan.io);
  the API key is shown on your account page.
- **Environment variable:** `SHODAN_API_KEY`
- **Free tier:** free membership covers host lookups.
- **What it adds:** subdomains, IP addresses, and technologies from
  Shodan's existing host database. Insyte queries stored results only
  and never requests an on-demand scan.

### Censys (`censys`)

- **Get a key:** create an account at [censys.io](https://censys.io)
  and generate API credentials; Censys issues an ID and a secret pair,
  and both are required.
- **Environment variables:** `CENSYS_API_ID` and `CENSYS_API_SECRET`
- **Free tier:** 250 queries/month.
- **What it adds:** certificate and host search results, contributing
  subdomains and certificates.

### SecurityTrails (`securitytrails`)

- **Get a key:** create an account at
  [securitytrails.com](https://securitytrails.com) and copy the API
  key from your account settings.
- **Environment variable:** `SECURITYTRAILS_API_KEY`
- **Free tier:** 50 queries/month.
- **What it adds:** historical DNS and subdomain inventory, including
  IP addresses seen for the target.

### GitHub (`github`)

- **Get a key:** create a read-only personal access token in your
  GitHub account settings at [github.com](https://github.com). The
  code-search endpoint requires authentication, so without a token this
  provider reports itself unavailable rather than silently degrading.
- **Environment variable:** `GITHUB_TOKEN`
- **Free tier:** free read-only personal access token.
- **What it adds:** public GitHub code and repository references to the
  target — hostnames, API endpoints, cloud resources, and
  configuration. Read-only: Insyte never authenticates with, uses, or
  acts on anything it discovers.

### AbuseIPDB (`abuseipdb`)

- **Get a key:** register at
  [abuseipdb.com](https://www.abuseipdb.com) and create an API key.
- **Environment variable:** `ABUSEIPDB_API_KEY`
- **Free tier:** 1,000 IP reputation checks/day.
- **What it adds:** an abuse-confidence score and recent report count
  on discovered IP addresses. It enriches addresses Insyte already
  found; it does not discover new assets.

### ProjectDiscovery Chaos (`chaos`)

- **Get a key:** free registration at
  [cloud.projectdiscovery.io](https://cloud.projectdiscovery.io).
- **Environment variable:** `CHAOS_API_KEY`
- **Free tier:** generous free subdomain quota.
- **What it adds:** the Chaos subdomain dataset, built from
  ProjectDiscovery's own internet-wide scanning.

### OpenCorporates (`opencorporates`)

- **Get a key:** free registration token at
  [opencorporates.com](https://opencorporates.com). Anonymous access
  to the search API was retired, so a token is required.
- **Environment variable:** `OPENCORPORATES_API_TOKEN`
- **Free tier:** free registration token.
- **What it adds:** best-effort company-name matching against the
  OpenCorporates company registration database. Matches are name-only
  and low-confidence unless otherwise corroborated.

### GrayhatWarfare (`grayhatwarfare`)

- **Get a key:** free "Registered" tier at
  [grayhatwarfare.com](https://grayhatwarfare.com).
- **Environment variable:** `GRAYHATWARFARE_API_KEY`
- **Free tier:** free "Registered" tier.
- **What it adds:** open cloud-bucket exposure search.

### Have I Been Pwned (`hibp`)

- **Get a key:** paid subscription key at
  [haveibeenpwned.com/api-key](https://haveibeenpwned.com/api-key).
  As of HIBP's 2024 terms there is no free tier.
- **Environment variable:** `HIBP_API_KEY`
- **Free tier:** none — paid only.
- **What it adds:** breach-metadata lookups (never passwords) for
  harvested email addresses and the target domain. Together with
  Hunter.io it gates the `email_osint` module: at least one of the two
  keys is needed for that module to run.

### Hunter.io (`hunterio`)

- **Get a key:** create an account at [hunter.io](https://hunter.io)
  and copy the API key from your account.
- **Environment variable:** `HUNTER_API_KEY`
- **Free tier:** 25 searches/month.
- **What it adds:** domain-scoped email discovery — publicly indexed
  professional email addresses for the domain, plus Hunter's inferred
  email-naming pattern. Together with Have I Been Pwned it gates the
  `email_osint` module: at least one of the two keys is needed for
  that module to run.

### Google Programmable Search (`google_cse`)

- **Get the values:** both values are required. Create a search engine
  at
  [programmablesearchengine.google.com](https://programmablesearchengine.google.com)
  (set it to search the whole web) for the `GOOGLE_CSE_CX` value, and
  an API key at
  [console.cloud.google.com](https://console.cloud.google.com) for
  `GOOGLE_CSE_API_KEY`.
- **Environment variables:** `GOOGLE_CSE_API_KEY` and `GOOGLE_CSE_CX`
- **Free tier:** 100 queries/day.
- **What it adds:** it gates the `google_dorking` module, which skips
  with an explicit reason until both values are set.

## Optional keys that raise limits

These providers already work without a key. Supplying one raises the
rate limit and improves coverage, but nothing is gated on them:

| Provider ID | Name | Environment variable | Effect of adding a key |
|---|---|---|---|
| `urlscan` | urlscan.io | `URLSCAN_API_KEY` | Higher limits on public scan archive search |
| `otx` | AlienVault OTX | `OTX_API_KEY` | Anonymous access is aggressively rate-limited; a key materially improves passive DNS and URL history coverage |
| `greynoise` | GreyNoise Community | `GREYNOISE_API_KEY` | The Community API answers unauthenticated requests at a reduced rate limit; a free key at [greynoise.io](https://greynoise.io) raises it |
| `nvd` | NVD | `NVD_API_KEY` | The NVD API works without a key at a reduced rate (5 requests / 30s); a free key from [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key) raises this substantially and is recommended for anything beyond occasional use |

## Public providers (no key needed)

These providers are used automatically on every scan. There is nothing
to register for and nothing to configure:

| Provider ID | Name | Purpose |
|---|---|---|
| `crtsh` | crt.sh | Certificate Transparency |
| `certspotter` | Cert Spotter | Certificate Transparency |
| `hackertarget` | HackerTarget | Passive host search |
| `rapiddns` | RapidDNS | Subdomain dataset |
| `otx` | AlienVault OTX | Passive DNS / threat intel |
| `wayback` | Wayback Machine | Historical URLs |
| `commoncrawl` | Common Crawl | Historical index |
| `urlscan` | urlscan.io | Public scan archive |
| `rdap` | RDAP | Registration data |
| `ripestat` | RIPEstat | Network registration |
| `bgp_origin` | bortzmeyer.org | BGP origin |
| `grepapp` | grep.app | Public code search |
| `nvd` | NVD | CVE data |
| `epss` | EPSS | Exploit prediction |
| `kev` | CISA KEV | Known exploited vulnerabilities |
| `greynoise` | GreyNoise Community | IP reputation |
| `threatfox` | ThreatFox | IOC matching |
| `urlhaus` | URLhaus | Malware URL matching |
| `sec_edgar` | SEC EDGAR | Corporate filings |
| `wikidata` | Wikidata | Corporate metadata |

Four of these (`otx`, `urlscan`, `greynoise`, and `nvd`) also accept
an optional key that raises their limits; see
[Optional keys that raise limits](#optional-keys-that-raise-limits)
above.

A few notes on how the public providers behave:

- Certificate Transparency coverage comes from both crt.sh and Cert
  Spotter, so it survives one of the two services being unavailable.
- urlscan.io is searched for existing public scans of the target only.
  Insyte never submits the target for a new scan.
- ThreatFox and URLhaus are matched against their public recent-IOC
  and recent-URL exports locally, rather than queried per target.
- SEC EDGAR and Wikidata company matches are name-only and
  low-confidence unless otherwise corroborated.

## Rate limits

Free providers rate-limit, and Insyte respects provider budgets: each
provider adapter carries its own rate limiter, so a heavily
rate-limited provider returns fewer results rather than failing the
scan. Practical consequences:

- A scan can end `partial` simply because a provider was rate-limited
  or unreachable. The module list on the scan explains exactly which
  module was skipped or failed and why.
- Small free quotas are shared by everything that uses the key. A
  deployment-wide key in `.env` is spent by every account's scans,
  while a per-account key is spent only by that account. If several
  people share one deployment, per-account keys keep one user's scans
  from exhausting another user's quota.
- Provider responses are cached (`CACHE_TTL_PROVIDER`, default 3600
  seconds), so re-scanning the same target within the cache window
  does not spend the same quota again.
- Your use of provider APIs and public datasets through Insyte is
  subject to each provider's own terms, rate limits, and acceptable
  use policies. Respect them.

## Per-account keys in Settings

Instead of (or as well as) deployment-wide keys in `.env`, each account
can store its own provider keys under **Settings → Credentials** in
the UI:

- Keys are stored encrypted at rest with Fernet (AES-128-CBC + HMAC),
  keyed from `SECRET_KEY`. The UI shows only a masked hint, and keys
  are never returned to the browser in full.
- A user key overrides the deployment's environment default for that
  user's scans. Other accounts are unaffected.
- Sending an empty string for a field clears the stored value, and a
  stored key can be removed entirely from the same screen.
- Rotating or removing `SECRET_KEY` makes previously stored ciphertext
  undecryptable by design; re-enter the keys afterwards.
- The same operations are available over the API:
  `GET /api/credentials` lists per-provider configuration status,
  `PUT /api/credentials/{provider_id}` sets fields (an empty string
  clears a field), and `DELETE /api/credentials/{provider_id}` removes
  stored fields. For example:

  ```bash
  curl -X PUT http://localhost:8000/api/credentials/shodan \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"fields":{"api_key":"YOUR_KEY"}}'
  ```
