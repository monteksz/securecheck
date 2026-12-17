# Quick Start

1. **Sign in** with the bootstrap administrator account you configured in `.env`.
2. **Add a server** (Servers → Add server).
   - *Local target*: inspects the worker host/container. Confirm ownership and register.
   - *Remote Linux (SSH)*: hostname or IP, port, SSH user, password or private key. Confirm ownership.
3. **Verify the connection.**
   - Local: open the server and press **Test local target**. The result shows the OS and the **scan scope** (for the default Docker deployment this is `worker container` and a warning that the physical host is not inspected).
   - Remote: press **Probe host key**. The page shows the SHA-256 fingerprint the server presented. Compare it with the host's own key (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), tick the confirmation box and press **Pin this fingerprint**. Then press **Test authentication**.
4. **Run an audit.** Choose categories (default: all) and press **Start audit**. The job is queued in Redis and executed by the Celery worker. The audit page polls while the job is `queued` or `running`.
5. **Review results.** Click a result row to see the actual vs expected state, the recommendation and the evidence (source file or command, plus a sanitized excerpt).
6. **Review findings** under Findings, filtered by severity, category, server or status.
7. **Export** a JSON or PDF report from the audit page or the Reports page.

## Reading the result

| Status | Meaning |
|---|---|
| `PASS` | The rule was evaluated and matches the expected state. Evidence is attached. |
| `FAIL` | The rule was evaluated and does not match the expected state. Evidence is attached. |
| `UNKNOWN` | The rule applies but could not be determined (e.g. `/etc/shadow` is unreadable). The reason is in the actual field. |
| `ERROR` | A collector or handler crashed while executing the rule. |
| `NOT_APPLICABLE` | The rule does not apply (e.g. no systemd on the target). |

A finding is opened or refreshed by `FAIL`, `UNKNOWN` or `ERROR`, and resolved when a later audit returns `PASS` or `NOT_APPLICABLE` for the same (server, rule).

## Command line (scanner only)

The scanner engine also runs standalone:

```bash
python -m securecheck_scanner.cli --target local --scan-mode container --output report.json
python -m securecheck_scanner.cli --target ssh --host 203.0.113.10 --user audit \
    --key-file ~/.ssh/audit_key --host-key "<key-type> <base64-host-key>" --output report.json
```
