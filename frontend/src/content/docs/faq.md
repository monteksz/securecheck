# FAQ

**Does SecureCheck change anything on my servers?**
No. The scanner only reads files (SFTP locally/remotely) and runs commands from a closed read-only allowlist. There is no remediation feature and no arbitrary command endpoint. Tests check that a local scan leaves the host's file hashes and mtimes unchanged and that mutating commands are rejected before execution.

**Why does my local audit show `scan_scope: container`?**
Because the worker runs in Docker and inspected its own container filesystem. That is not the physical host. Run the worker on the host (`SECURECHECK_LOCAL_SCAN_MODE=host`) or use the `host-filesystem` overlay to read the host's `/` read-only.

**Why are some results UNKNOWN instead of FAIL?**
`UNKNOWN` means the check applies but could not be determined (permission denied, systemd absent, metadata cache unavailable, Match block unresolved). It is never treated as PASS. The reason is always in the result's "actual" field and in the evidence.

**What is the difference between score and coverage?**
The score is the severity-weighted share of PASS results among the rules that were decisively evaluated (PASS or FAIL). Coverage is the share of applicable rules that produced a decisive result. Always read them together.

**Is an outdated package a vulnerability?**
No. `PKG-002` fails only when the package manager classifies pending updates as **security** updates (apt repository sources containing `security`, or `dnf updateinfo list --security --cacheonly`). General updates are reported as context. Other package managers or unavailable metadata yield `UNKNOWN`.

**How are findings created and resolved?**
A FAIL, UNKNOWN or ERROR result opens (or refreshes) one finding per (server, rule). A later PASS or NOT_APPLICABLE for the same rule resolves it. `times_seen`, `first_seen_at` and `last_seen_at` track history.

**Can I edit rules from the dashboard?**
No. The Security Rules page is read-only. Rules live in YAML files shipped with the scanner and are validated at startup; changing them requires a code/config change and restart.

**How do I scan a host behind SSH without trusting the network?**
Pin the host key: probe, compare the SHA-256 fingerprint with the host's own key out-of-band, then pin it. Connections use `RejectPolicy` and fail on any mismatch; nothing is auto-accepted.

**Why can't I add 169.254.169.254 or 127.0.0.1?**
Link-local/metadata addresses are always refused (SSRF protection). Loopback is refused unless `SECURECHECK_ALLOW_LOOPBACK_TARGETS=true` is set for a testbed.

**Which roles exist?**
`admin` (everything, sees all resources), `analyst` (manages their own servers, runs audits, creates reports; no user management or deletions), `viewer` (installation-wide read-only). See Security.

**What are the limitations?**
Baseline ruleset (27 rules), not a CIS benchmark or CVE scanner; SSH `Match` blocks need effective-config resolution; command checks unavailable in `host-filesystem` mode; container workers cannot read `/etc/shadow` or run `nft` without privileges; no jump hosts; PDF text is Latin-1 only. Details are kept in the README and Architecture docs.
