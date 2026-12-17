# Security Score

Each completed audit shows two numbers: a **score** (0–100) and a **coverage** percentage. They are computed by the scanner engine from the rule results and the rule metadata.

## Weights

| Severity | Weight |
|---|---|
| critical | 10 |
| high | 6 |
| medium | 3 |
| low | 1 |
| info | 0 |

## Formulas

```
score    = 100 × sum(weight of rules with status PASS)
               / sum(weight of rules with status PASS or FAIL)

coverage = 100 × (PASS + FAIL)
               / (PASS + FAIL + UNKNOWN + ERROR)
```

- Only rules that were actually executed in the selected categories and are enabled participate.
- `UNKNOWN` and `ERROR` never count as passing; they reduce coverage (and therefore the confidence the score deserves).
- `NOT_APPLICABLE` results (e.g. no systemd) are excluded from both score and coverage.
- Rules with weight 0 (`info`) do not move the score.
- If nothing weighted could be decisively evaluated, `score` is `null` and the UI shows `n/a`.
- Scores are rounded to one decimal place.

Example: PASS high (6) + FAIL critical (10) + FAIL low (1) → 6 / 17 → score 35.3, coverage 100. The same two results plus one UNKNOWN critical → same score 35.3, coverage 75.

## How to read it

- A score of 100 with 60% coverage means every decisive rule passed — **not** that the server is secure. Six of ten applicable checks could not be evaluated.
- A container-scoped scan (`scan_scope = container`) describes the worker container, not the host. The scope is shown next to the score in the UI and in reports.
- Score and coverage are reported together in the audit summary, the overview page, findings context and every report. The formula is shown in the UI ("How the score is calculated") and in JSON/PDF reports.

SecureCheck is a baseline check tool. A high score is not a security certification; review the individual findings and their evidence.
