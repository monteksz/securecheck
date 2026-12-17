# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately using GitHub's private vulnerability reporting ("Security" tab →
"Report a vulnerability") or by contacting the maintainers listed in the repository profile. **Do not open a
public issue for a vulnerability.**

Include: affected version/commit, a description, reproduction steps (a proof of concept if you have one), and
the impact you believe it has. You can expect an acknowledgement within 5 working days and a status update at
least every 10 working days until resolution.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Security invariants (please report violations)

These properties are load-bearing for SecureCheck. A bug that breaks any of them is a security issue:

1. **Read-only scanning.** No code path modifies a target. The scanner executes only commands from the closed
   allowlist in `securecheck_scanner/readonly.py`; there is no remediation, shell or arbitrary-command endpoint.
2. **No fabrication.** Every PASS/FAIL result carries evidence that traces to a collector artifact; evidence is
   sanitized (`sanitize.py`). `/etc/shadow` hashes are never stored.
3. **Credential protection.** SSH passwords and private keys are encrypted at rest with Fernet, never returned
   by the API, never written to audit logs or evidence.
4. **Host-key verification.** Remote connections use `RejectPolicy` with pinned keys; a missing or mismatched
   key is refused, never auto-accepted.
5. **Authorization is server-side.** RBAC and ownership scoping are enforced by FastAPI dependencies on every
   route; unsafe requests require the session-bound CSRF header.
6. **Target policy.** Remote target validation rejects metadata/link-local/multicast addresses, refuses
   scheme/userinfo/shell characters and re-validates at connect time.
7. **No secrets in logs.** Passwords, session tokens, private keys and the encryption key are never logged.

## Hardening notes for operators

- Set `SECURECHECK_COOKIE_SECURE=true` and serve the dashboard over HTTPS in production.
- Keep `SECURECHECK_ALLOW_LOOPBACK_TARGETS=false` outside testbeds.
- Rotate `SECURECHECK_ENCRYPTION_KEY` only with a credential re-entry plan (existing blobs become unreadable;
  the API returns `credential_decryption_failed`).
- Do not publish PostgreSQL or Redis ports; the provided Compose file does not.
- The bootstrap administrator is only created when the users table is empty; remove the bootstrap variables
  from `.env` after the first start if you provision users another way.
- The Redis rate limiter fails open (logs a warning) if Redis is unreachable; see `docs/ARCHITECTURE.md`.
