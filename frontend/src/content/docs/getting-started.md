# What SecureCheck does

SecureCheck is an open-source Linux security auditing platform. It inspects a Linux target through a web dashboard, records **evidence-based findings**, and explains what it could and could not evaluate.

SecureCheck is **read-only by design**:

- it never modifies SSH, firewall, user, package or service configuration on a target;
- it has no remediation, script, shell or arbitrary-command feature — not in the UI, not in the API;
- every PASS or FAIL result cites the collector output it came from (file path or command, plus a sanitized excerpt);
- anything it cannot determine is reported as `UNKNOWN` (applicable but undeterminable), `ERROR` (execution failure) or `NOT_APPLICABLE` (does not apply to the target) — never as `PASS`.

## Core concepts

| Concept | Meaning |
|---|---|
| **Server** | A registered target: a local target (the worker's host/container) or a remote Linux host reached over SSH. |
| **Audit** | One execution of the ruleset against a server, in the background worker. Holds results, score and coverage. |
| **Rule** | A YAML definition (id, category, severity, expected state, recommendation) bound to a registered Python handler. |
| **Result** | The normalized outcome of one rule: status, actual vs expected state, evidence. |
| **Finding** | A persistent open item per (server, rule) created by FAIL / UNKNOWN / ERROR results and resolved by a later PASS. |
| **Report** | A stored JSON or PDF export of a completed audit with checksum. |

## What you get

- Local and remote (SSH) Linux security scanning across six categories: SSH, firewall, users & privilege, packages, services, file permissions.
- 27 built-in rules (`SSH-001`…`SSH-011`, `FW-001`…`FW-003`, `USR-001`…`USR-004`, `PKG-001`…`PKG-003`, `SVC-001`…`SVC-004`, `PERM-001`…`PERM-002`).
- A transparent 0–100 score weighted by severity **and** a separate coverage figure.
- Findings with first-seen/last-seen timestamps, filters and full evidence.
- JSON and PDF reports, audit comparison, an audit log of every mutation, and RBAC.

## What it is not

- It is not a vulnerability scanner for application code or CVE matching. Package rules distinguish *security updates reported by the package manager* from general updates and never label an outdated package as a vulnerability.
- It is not a CIS benchmark implementation. The ruleset is a documented baseline.
- It does not remediate. Recommendations are manual guidance only.

Start with [Installation](/docs/getting-started/installation) and [Quick Start](/docs/getting-started/quickstart).
