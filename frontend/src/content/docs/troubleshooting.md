# Troubleshooting

## The API container exits at startup

Check the logs: `docker compose --env-file .env -f deploy/docker-compose.yml logs api`.

- **"invalid ruleset"** — a YAML file under `backend/scanner/securecheck_scanner/rules/` failed validation (unknown handler, duplicate id, bad field). The message lists every problem with file and line context.
- **"SECURECHECK_ENCRYPTION_KEY is not a valid Fernet key"** — generate one with
  `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`.
- **No administrator was created** — the `users` table was empty and `SECURECHECK_BOOTSTRAP_ADMIN_EMAIL`/`PASSWORD` were unset or the password was shorter than 12 characters. Set them and restart; bootstrap only runs while no user exists.

## "ECONNREFUSED" / connection reset from the browser

Open the frontend origin (`http://localhost:8080` in Compose). In development the Vite server proxies `/api` to `127.0.0.1:8000`; make sure the API runs there.

## Every mutation returns 403 `csrf_failed`

The `X-CSRF-Token` header is missing or does not match the session. Reload the page after signing in (the SPA reads the `sc_csrf` cookie set at login). Requests made with curl need both the `sc_session` cookie and the `X-CSRF-Token` header.

## Every mutation returns 429 `rate_limited`

The API limiter allows `SECURECHECK_API_MAX_REQUESTS` per `SECURECHECK_API_WINDOW_SECONDS` per IP, login `SECURECHECK_LOGIN_MAX_ATTEMPTS` per `SECURECHECK_LOGIN_WINDOW_SECONDS`. Wait for `Retry-After`, or raise the limits in `.env`.

## A remote audit fails with `host_key_unverified`

No host key is pinned. Probe the host key, compare the fingerprint out-of-band and pin it (see Remote SSH Scanning).

`host_key_mismatch` means the host presented a different key than the pinned one. SecureCheck will not connect. If the host was legitimately rebuilt, remove the pinned key and pin the new fingerprint after verifying it.

`auth_failed` — the stored username/password/key was rejected by the target. Re-register the server to store a new credential (credentials cannot be read back through the API).

`connection_failed` — DNS failure, refused connection or timeout (`SECURECHECK_SCANNER_CONNECT_TIMEOUT`, default 10s). Check the target policy: metadata and link-local addresses are refused with `target_not_allowed`; loopback requires `SECURECHECK_ALLOW_LOOPBACK_TARGETS=true`.

## A local scan says it scanned a container

That is the honest default when the worker runs in Docker. The audit's `scan_scope` is `container` and the UI warns you. To scan the host use the `host-filesystem` overlay (read-only `/host` mount, command collectors unavailable) or run the worker directly on the host with `SECURECHECK_LOCAL_SCAN_MODE=host`.

## Many rules are UNKNOWN

Look at the "actual" field: it names the reason.

- `permission denied` reading `/etc/shadow` → the worker user lacks permission (expected for non-root containers).
- `permission denied: nft list ruleset requires CAP_NET_ADMIN` → nftables cannot be inspected without the capability.
- "systemd is not running on this target" → service rules are `NOT_APPLICABLE` (container without systemd).
- "npm/apt/dnf metadata cache is not available (--cacheonly used to avoid modifying the host)" → refresh the host's package metadata yourself; SecureCheck will not modify the host to do it.
- "setting not present in the global scope and a Match block exists" → run with a root/sshd-config-readable worker so `sshd -T` or `sshd -G` can resolve the effective value.

## An audit is stuck in "running"

Each rule refreshes the job's heartbeat. If the worker dies, the API or worker startup marks jobs with a stale heartbeat (> `SECURECHECK_STALE_JOB_SECONDS`, default 120 s) as `interrupted`. Open the audit and press **Retry audit** (or `POST /api/v1/audits/{id}/retry`). Retrying is safe because scanning is read-only. A running audit can be cancelled; the worker stops at the next rule.

## Reports

`409 audit_not_completed` — only completed audits can be reported; retry a failed/interrupted audit first.
`410 report_file_missing` — the stored file was removed; generate the report again.

## PDF text looks like `?`

The PDF uses the built-in Helvetica font (Latin-1). Non-Latin characters are replaced. Use the JSON report for exact text.
