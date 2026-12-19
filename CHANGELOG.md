# Changelog

All notable changes to Insyte will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- README use cases section covering attack-surface review, bug bounty
  reconnaissance, continuous exposure monitoring, CVE exposure triage, client
  reporting, and security education.
- README privacy policy describing what Insyte stores, what leaves the
  deployment, and how provider requests are handled.
- README credits and a disclaimer and acceptable use section (14 Dec 2026).
- README roadmap covering near-term next steps (more providers, scheduled
  report delivery, and additional export formats) and longer-term ideas,
  clearly marked as ideas rather than promises.
- README FAQ covering why scans end `partial`, whether provider API keys
  are required, what can be scanned, report availability, authorised use,
  closing registration with `ALLOW_REGISTRATION=false`, and the effects of
  rotating `SECRET_KEY`.

## 1.0.0 - 2026-10-27

### Added

- Initial release of Insyte, a passive exposure intelligence platform that
  correlates publicly observable infrastructure, URLs, APIs, JavaScript,
  certificates, technologies, cloud assets, historical observations, and
  indexed exposures into one evidence-backed attack-surface graph.
- 29 intelligence modules covering passive intelligence and opt-in web surface
  collection, with dependency-wave orchestration and per-module reporting of
  what ran, skipped, or failed.
- 32 external provider adapters. All providers are optional: the core platform
  works with zero API keys, and a provider without a key reports itself
  unavailable while the scan continues.
- Correlation and confidence scoring with per-source provenance, plus
  version-range CVE matching against NVD configurations, layered with EPSS
  scores and the CISA KEV catalogue.
- Docker Compose stack (PostgreSQL, Redis, API, Celery workers, scheduler, and
  frontend) started with a single `docker compose up --build`, with database
  migrations run automatically.
- Continuous integration workflow covering backend tests and frontend
  typechecking.
- JWT authentication with per-user accounts, per-account provider credentials
  encrypted at rest, scheduled scans, and PDF, Markdown, and JSON report
  export.
