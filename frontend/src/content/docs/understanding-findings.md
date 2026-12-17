# Understanding Findings

A **finding** is the persistent record of something that needs attention on a server, keyed by (server, rule).

## Lifecycle

| Audit result | Effect on the finding |
|---|---|
| `FAIL` | Open a new finding, or refresh the existing open one (`last_seen_at` updated, `times_seen` incremented). |
| `UNKNOWN` | Same as FAIL, with `result_status = UNKNOWN`. A finding does not only mean "insecure" — it can mean "could not be determined". |
| `ERROR` | Same as FAIL, with `result_status = ERROR`. |
| `PASS` / `NOT_APPLICABLE` | An open finding for that rule is marked `resolved` (`resolved_at` set). |

When a resolved finding re-opens, `first_seen_at` is reset to the re-open time, `resolved_at` is cleared and `times_seen` keeps counting.

## Fields

- **severity** — from the rule definition (critical/high/medium/low/info).
- **result_status** — the latest non-pass rule status (FAIL, UNKNOWN or ERROR).
- **title / description / expected / actual** — from the rule and the latest evaluation.
- **evidence** — the latest evidence snapshot: source (file path or command), description and a sanitized excerpt.
- **recommendation** — manual guidance. SecureCheck never applies it.
- **first_seen_at / last_seen_at / times_seen** — history across audits.

## Filtering

The Findings page filters by severity, category, server, status (open / resolved / open + resolved) and free-text search over title, rule id, description and actual state. Filters are applied server-side by the API.

## What findings are not

- A finding on an `UNKNOWN` result is **not** a vulnerability and **not** a pass: it tells you the check could not be evaluated (for example `/etc/shadow` is unreadable to the worker account). The reason is shown in actual.
- Evidence excerpts are sanitized (`password=…`, bearer tokens, private key blocks and URL credentials are redacted) and bounded. Password hashes from `/etc/shadow` are classified and discarded by the collector; they never enter the database.
- An `UNKNOWN` result that stems from running inside a container (e.g. `nft list ruleset` needs CAP_NET_ADMIN) is visible as such; it is not a configuration defect of the target.
