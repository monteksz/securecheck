# Screenshots

All images are captured from the running Docker Compose deployment (dark theme, 1440×900 unless noted) by
`frontend/scripts/ui_verify.mjs`:

```bash
node frontend/scripts/ui_verify.mjs --base-url http://127.0.0.1:8080 \
     --email admin@example.com --password '<admin password>'
```

The script uses fictional demonstration data only: two targets named `demo-web-01` (the repository's SSH testbed
container) and `demo-local-01` (the local worker, container scope), plus the placeholder administrator
`admin@example.com`. No real servers, credentials, tokens or private addresses appear in any image. The
demonstration database is discarded after capture; the files below are the only output kept in the repository.

| File | Page | What it shows |
|---|---|---|
| `dashboard.png` | `/` | Overview: KPIs, latest assessment (score 71.3 / coverage 90.5% for `demo-web-01`), findings by severity, recent audit activity, recent findings, scan scope per server, container-scope warning |
| `servers.png` | `/servers` | Registered targets with kind, connection state, last scan scope and last test |
| `server-detail.png` | `/servers/:id` | Remote SSH target: pinned host-key fingerprint, probe/auth controls, audit category selection, audit history, danger zone |
| `security-audit.png` | `/audits/:id` | Completed audit: score/coverage donut, counts, 27 results, expanded SSH-001 with `sshd -G` evidence, compare card |
| `finding-detail.png` | `/findings/:id` | Finding lifecycle (first/last seen, times seen), actual vs expected state, manual recommendation, evidence |
| `findings.png` | `/findings` | Filterable findings table (search, severity, category, server, status) |
| `reports.png` | `/reports` | Report generation (JSON/PDF), audit comparison, stored reports with size and SHA-256 |
| `security-rules.png` | `/rules` | Read-only catalogue of the 27 rules; expanded rule with handler, expected state, recommendation |
| `documentation.png` | `/docs` | In-app documentation center (5 categories, 14 articles, search) |
| `documentation-score.png` | `/docs/concepts/security-score` | Security-score article with TOC, formula and worked example |
| `settings.png` | `/settings` | Account and permissions, deployment configuration, users, security audit log |
| `login.png` | `/login` | Sign-in page |
| `mobile-nav.png`, `mobile-findings.png` | `/findings` at 390×844 | Mobile drawer navigation and responsive findings table |

Expected `UNKNOWN` results in the SSH screenshot come from the non-root `audit` testbed account (`/etc/shadow`,
`ufw status`); service rules are `NOT_APPLICABLE` because the testbed container has no systemd.
