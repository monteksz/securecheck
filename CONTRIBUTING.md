# Contributing to SecureCheck

Thanks for helping. Two rules come before everything else:

1. **SecureCheck stays read-only.** Do not add remediation, shell, arbitrary-command or "fix" features. New
   collectors may only use the allowlisted read-only commands or plain file reads.
2. **Results must be evidence-based.** A rule that cannot determine its state returns `UNKNOWN`/`ERROR`, never
   `PASS`. Recommendations are manual text only.

## Development setup

```bash
python3.12 -m venv .venv && .venv/bin/pip install -e "backend[dev]"
docker compose -f scripts/docker-compose.dev.yml up -d      # PostgreSQL :55432, Redis :56379
cd backend && ../.venv/bin/alembic upgrade head
../.venv/bin/uvicorn securecheck.main:app --port 8000        # API
../.venv/bin/celery -A securecheck.worker.celery_app.celery_app worker -Q audits --loglevel=info
cd ../frontend && npm ci && npm run dev                       # SPA on :5173, proxies /api
```

Environment for the backend when running outside Compose: see `.env.example`
(`SECURECHECK_DATABASE_URL=postgresql+asyncpg://securecheck:securecheck-dev-password@localhost:55432/securecheck`,
`SECURECHECK_REDIS_URL=redis://localhost:56379/0`, `SECURECHECK_ENCRYPTION_KEY`, bootstrap admin variables).

## Tests

```bash
cd backend && ../.venv/bin/python -m pytest -q                 # scanner + backend tests (needs dev services)
cd frontend && npm run typecheck && npm run lint && npm test && npm run build
python scripts/live_integration.py --help                      # harness for a running deployment
```

- Scanner tests (`backend/scanner_tests/`) need no services.
- Backend tests (`backend/tests/`) use the `securecheck_test` database on the dev PostgreSQL and Redis DB 1.
  `conftest.py` creates the database and runs `alembic upgrade head`; tests truncate tables between cases.
- Live tests in `backend/tests/live/` are deselected by default (`-m live` to run them against a deployment).
- Never weaken or skip a failing test to make a change look green.

## Adding a security rule

1. Add the rule to the right YAML file in `backend/scanner/securecheck_scanner/rules/` (unique id, valid
   category/severity, `handler` name).
2. Add a collector fact in the category collector if you need new data. Record provenance (`source`) and use
   `unavailable` reasons instead of raising.
3. Implement the handler in `backend/scanner/securecheck_scanner/handlers/<category>.py` and register it with
   `@register("name")`. Return `passed()`, `failed()`, `unknown()` or `not_applicable()` from `common.py` and
   attach `evidence()` items. Never include secrets or `/etc/shadow` hashes.
4. Add tests: handler status cases (PASS/FAIL/UNKNOWN), and a collector test with `FakeTarget` if the
   collector changed. Update `frontend/src/content/docs/security-rules.md` and `CHANGELOG.md`.
5. If the rule needs a new command, add it to the allowlist in `readonly.py` only if it is strictly read-only,
   and add an allow/deny test in `scanner_tests/test_loader_readonly_engine.py`.

## Code style

- Python: type hints, small modules, no dynamic code execution, no `shell=True`. Formatting is standard 4-space
  PEP 8; keep lines readable.
- TypeScript: strict mode, no `any` in exported contracts, mirror API types in `frontend/src/lib/types.ts`.
- Docs: keep in-app docs (`frontend/src/content/docs/`) and `README.md` in sync with behaviour. Do not document
  commands or environment variables that do not exist.

## Commits and PRs

- Never commit secrets, real hostnames, private keys, `.env`, database dumps or build artifacts.
- Describe what changed, which tests you ran (with output), and any limitations you knowingly leave.
- By contributing you agree your work is licensed under the MIT License (see `LICENSE`).
