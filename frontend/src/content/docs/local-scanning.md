# Local Scanning

A **local target** is inspected from the machine the Celery worker runs on, without SSH. What exactly is inspected depends on `SECURECHECK_LOCAL_SCAN_MODE`.

| Mode | What is inspected | How to use |
|---|---|---|
| `container` (default in Compose) | The worker **container's** filesystem, packages and services. | Default `docker-compose.yml`. Every audit records `scan_scope=container`, the UI shows a warning and reports print the scope. |
| `host` | The host the worker runs on directly. | Run the worker as a systemd service on the host (no container), with `SECURECHECK_LOCAL_SCAN_MODE=host`. |
| `host-filesystem` | The host's `/` mounted **read-only** at `/host` inside the worker container. | `docker compose --env-file .env -f deploy/docker-compose.yml -f deploy/docker-compose.host-scan.yml up -d`, which sets `SECURECHECK_LOCAL_SCAN_MODE=host-filesystem` and `SECURECHECK_LOCAL_ROOT_PREFIX=/host`. |

`auto` (the code default) chooses `container` when the worker detects it is containerised, otherwise `host`.

## Why the distinction matters

A container-scoped scan cannot see the host's real `/etc/ssh/sshd_config`, `/etc/shadow`, package database or running services unless those are part of the image. SecureCheck never presents a container scan as a host scan: the scope is stored on the audit, shown in the dashboard next to the score and written into reports.

In `host-filesystem` mode, command-based collectors are unavailable (no systemctl/sshd run against the mounted tree). Rules that need commands return `UNKNOWN` with the reason "command collectors are unavailable in host-filesystem scan mode"; file-based rules (SSH config, passwd/shadow, sensitive path permissions, sudoers, os-release, dpkg database paths visible under `/host`) still work where they read files.

## Permissions

The worker runs as a non-root user by default. Consequences, reported honestly as `UNKNOWN`:

- `/etc/shadow` is unreadable → `USR-002` is `UNKNOWN` ("permission denied").
- `nft list ruleset` requires CAP_NET_ADMIN → `FW-001` is `UNKNOWN` unless UFW/firewalld state is readable or the worker has the capability.
- `ufw status` requires root → `UNKNOWN:permission` for the UFW probe.
- `sshd -T` needs readable host keys; SecureCheck then falls back to `sshd -G` (OpenSSH ≥ 9.8) or its own parser.

If you need these checks, grant the narrow capability (for example `CAP_NET_ADMIN` for nftables) or run the worker as root in a dedicated deployment — that is a deployment decision, documented here, not a default.

## Confirming the scope

On the server page press **Test local target**. The response shows the detected OS, kernel and the exact `scan_scope` plus any warning notes (for example "The worker is running in a container: files and services inspected are the container's, not the physical host's.").
