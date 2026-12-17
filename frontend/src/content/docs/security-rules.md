# Security Rules

Rules are defined in YAML files under `backend/scanner/securecheck_scanner/rules/` (one file per category) and validated at API and worker startup. An invalid ruleset (unknown handler, duplicate id, bad severity, unsupported platform, unknown field, unsupported `schema_version`) stops the application with a clear error.

## Rule schema

```yaml
schema_version: 1
rules:
  - id: SSH-001                 # ^[A-Z][A-Z0-9]{1,7}-\d{2,4}$, unique across files
    name: SSH root login is disabled
    category: ssh               # ssh | firewall | users | packages | services | files
    severity: high              # critical | high | medium | low | info
    description: >              # what the rule checks
      ...
    handler: ssh_root_login     # name registered in the Python registry
    expected: "PermitRootLogin no"
    recommendation: "..."       # manual guidance only
    platforms: [linux]          # only linux is supported
    enabled: true
    check: {}                   # handler-specific parameters
```

YAML never contains executable code. `handler` must resolve through the explicit registry (`@register("name")` decorators in `securecheck_scanner/handlers/`); anything else is rejected at load time.

## Built-in rules (27)

| ID | Category | Severity | Checks |
|---|---|---|---|
| SSH-001 | ssh | high | PermitRootLogin is `no` (uses `sshd -T`, `sshd -G` or a parsed config with OpenSSH defaults) |
| SSH-002 | ssh | high | PasswordAuthentication is `no` |
| SSH-003 | ssh | medium | PubkeyAuthentication is `yes` |
| SSH-004 | ssh | high | Protocol 1 is not enabled |
| SSH-005 | ssh | medium | MaxAuthTries ≤ 4 (`check.max_auth_tries`) |
| SSH-006 | ssh | high | PermitEmptyPasswords `no` |
| SSH-007 | ssh | low | X11Forwarding `no` |
| SSH-008 | ssh | high | `/etc/ssh/ssh_host_*_key` owner-only (no group/other bits), owned by root — metadata only |
| SSH-009 | ssh | high | `sshd_config` owned by root, not group/other writable |
| SSH-010 | ssh | medium | PermitUserEnvironment `no` |
| SSH-011 | ssh | low | LoginGraceTime ≤ 60s (`check.max_login_grace_seconds`) |
| FW-001 | firewall | high | UFW / firewalld / nftables is active and inspectable |
| FW-002 | firewall | medium | Default inbound policy is deny/reject (not applicable without an active firewall) |
| FW-003 | firewall | low | The active firewall's systemd unit is enabled at boot |
| USR-001 | users | critical | Only `root` has UID 0 |
| USR-002 | users | critical | No login account has an empty password field in `/etc/shadow` (hash never stored) |
| USR-003 | users | medium | Members of `sudo`/`wheel`/`admin` ≤ 1 (`check.privileged_groups`, `check.max_members`) |
| USR-004 | users | medium | No `NOPASSWD` entries in `/etc/sudoers` or `/etc/sudoers.d/*` |
| PKG-001 | packages | low | Distribution/package manager within the supported baseline (Debian/Ubuntu, RHEL/Fedora family, Alpine) |
| PKG-002 | packages | high | No pending **security** updates (apt sources containing `security`, `dnf updateinfo list --security --cacheonly`); general updates are reported separately |
| PKG-003 | packages | low | Package inventory is readable |
| SVC-001 | services | medium | No failed systemd services |
| SVC-002 | services | low | Service inventory readable (NOT_APPLICABLE when systemd is absent) |
| SVC-003 | services | medium | No legacy services active (telnet, rsh, rlogin, ftp variants, tftp, xinetd) |
| SVC-004 | services | medium | `auditd.service` installed and running |
| PERM-001 | files | high | Permissions/ownership of `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/ssh/sshd_config` |
| PERM-002 | files | medium | Bounded scan (roots `/etc`, `/usr/local/bin`, `/opt`; depth 4; ≤3000 files; 3s; symlinks skipped) finds no world-writable regular files |

## How SSH configuration is resolved

1. `sshd -T` — the fully effective configuration (includes Match defaults). Fails for non-root when host keys are unreadable.
2. `sshd -G` — OpenSSH ≥ 9.8: parses the config without loading host keys.
3. Otherwise SecureCheck parses `/etc/ssh/sshd_config` and its `Include` globs itself (first value wins, Include processed at its position, OpenSSH defaults applied for unset keywords). If a `Match` block exists, keywords not set in the global scope become `UNKNOWN`, because a Match block may override them.

The evidence source always names which method produced the value (`sshd -T`, `sshd -G`, a config file path, or `OpenSSH default`).

## Read-only command policy

Collectors can only execute binaries from a closed allowlist (`readonly.py`): `sshd -T/-G`, `systemctl list-units|list-unit-files|is-enabled|is-active|show|list-timers`, `ufw status|show listening`, `firewall-cmd --state|--list-all|…`, `nft list ruleset|tables`, `dpkg-query -W`, `apt list --upgradable`, `rpm -qa`, `dnf|yum check-update|updateinfo --cacheonly`, `apk info|version`, `ss`, `uname`. Any other argv raises `ReadOnlyViolation` before execution; locally argv runs with `shell=False` and a fixed minimal environment; remotely it is quoted token by token.
