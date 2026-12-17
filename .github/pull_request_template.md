## Summary

<!-- What does this change do, and why? Note any user-visible impact. -->

## Security considerations

<!-- Any effect on outbound collection, SSRF protections, secret handling, or authentication/authorisation? Write "None" if there is none. -->

## Checklist

- [ ] Backend tests pass (`cd backend && pytest -q`), or this change does not
      touch the backend.
- [ ] Backend static checks pass (`ruff check app/`, `mypy app/`,
      `bandit -r app/ -c pyproject.toml`), or this change does not touch the
      backend.
- [ ] Frontend build and typecheck pass (`cd frontend && npm run build &&
      npm run typecheck`), or this change does not touch the frontend.
- [ ] No exploitation, authentication bypass, brute-force, fuzzing, or
      payload-delivery features are added. Insyte stays read-only.
- [ ] New detections record provenance and confidence, and modules that cannot
      run skip with a reason instead of returning an empty success.
- [ ] No secrets, API keys, or credentials are logged, returned, persisted in
      plain text, or committed.
- [ ] Provider calls go through the shared guarded HTTP client and rate
      limiter, and degrade cleanly when unconfigured.
- [ ] Documentation is updated where behaviour, configuration, or setup
      changed (README, docs/, CHANGELOG Unreleased section).
