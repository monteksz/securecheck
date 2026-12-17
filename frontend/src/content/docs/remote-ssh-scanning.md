# Remote SSH Scanning

Remote targets are Linux hosts reached over SSH through **paramiko**. SecureCheck never accepts arbitrary commands from users; the remote side only executes the allowlisted read-only collectors and reads files over SFTP.

## Registration

`POST /api/v1/servers` with `kind: "remote"` requires:

- `hostname` — an IP literal or DNS name (no scheme, path, query, userinfo, whitespace or shell characters);
- `port` (default 22) and `ssh_username` (`^[a-z_][a-z0-9_.-]{0,63}$`);
- `credential`: either `{kind: "ssh_password", password}` or `{kind: "ssh_private_key", private_key, passphrase?}` (the key is parsed at registration; invalid keys are rejected with `invalid_private_key`);
- `ownership_confirmed: true` — you confirm you own or are authorized to audit the system.

The credential is validated, encrypted with Fernet (`SECURECHECK_ENCRYPTION_KEY`) and stored in `server_credentials`. It is never returned by any endpoint, never written to the audit log and never placed in evidence.

## Target policy (SSRF protection)

- Hostnames are syntactically validated and resolved; **every** resolved address is checked.
- Rejected: link-local (`169.254.0.0/16`, `fe80::/10` — including cloud metadata 169.254.169.254), multicast, reserved, unspecified.
- Loopback is rejected unless `SECURECHECK_ALLOW_LOOPBACK_TARGETS=true` (testbeds only).
- Private ranges (RFC1918, ULA) are allowed by default because auditing internal servers is the product's purpose; set `SECURECHECK_BLOCK_PRIVATE_TARGETS=true` to refuse them.
- Validation is repeated inside the worker at connect time, so a DNS answer that changes between registration and audit cannot redirect the connection.

## Host-key pinning flow

SecureCheck does not trust-on-first-use. The flow is explicit:

1. **Probe** (`POST /api/v1/servers/{id}/test` with `{"mode": "probe"}`) performs an SSH handshake without sending any credential and returns the key type and SHA-256 fingerprint the server presents. The connection is closed right after key exchange.
2. The operator compares that fingerprint with the host's own key, e.g. `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the target.
3. **Pin** (`POST /api/v1/servers/{id}/host-key` with `{"fingerprint": "SHA256:…"}`) probes again and stores the key only if the presented fingerprint equals the one you confirmed. A different key already pinned for that host produces `409 host_key_mismatch` — the UI requires you to remove the pin explicitly before re-pinning a rebuilt host.
4. **Authenticate** (`POST /api/v1/servers/{id}/test` with `{"mode": "auth"}`): the scheduled host key is added to the client's host-key store and `RejectPolicy` is active, so paramiko verifies the server key **before** any password or key material is used. Failure modes are distinct: `host_key_unverified` (no pin), `host_key_mismatch` (wrong key, with the presented fingerprint), `auth_failed`, `connection_failed`.

The worker uses the same pinned keys and `RejectPolicy` for every audit; a host that presents a different key fails the audit with `host_key_mismatch`.

## What runs on the remote host

Only the allowlisted commands (`readonly.py`) executed with per-command timeouts (`SECURECHECK_SCANNER_COMMAND_TIMEOUT`, default 15s) and output limits (256 KiB stdout/stderr per command, 512 KiB per file read). Commands are built as argument lists from collector constants, never from user input, and executed with `shlex.join`. File reads use SFTP read-only. There is no shell endpoint, no upload and no write operation.

## Requirements on the target

- SSH server reachable on the configured port; an account with permission to read the files the rules inspect (many checks degrade to `UNKNOWN` when a file is unreadable).
- No elevated privileges are required for most rules; `sshd -T` may need root/readable host keys, in which case the `sshd -G` or parser fallback is used.
- Package update checks: Debian/Ubuntu via `apt list --upgradable`; RHEL/Fedora family via `dnf/yum check-update --cacheonly` (no network access, no cache writes — if the metadata cache is missing the result is `UNKNOWN`); Alpine inventory via `apk info -v`, update classification stays `UNKNOWN`.

## Limitations

- No jump hosts / ProxyJump, no IPv6 scope IDs, no keyboard-interactive or agent authentication.
- Host keys of type `ssh-dss` are rejected by newer paramiko versions.
- A host-key mismatch is never auto-accepted or auto-replaced.
