"""Standalone scanner CLI.

Examples:
  python -m securecheck_scanner.cli --target local --output report.json
  python -m securecheck_scanner.cli --target local --scan-mode container --categories ssh,users
  python -m securecheck_scanner.cli --target ssh --host 127.0.0.1 --port 2222 --user audit \
      --key-file ~/.ssh/audit_key --host-key "ssh-ed25519 AAAA..." --output report.json
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from .engine import run_scan
from .report import report_to_json
from .targets import (HostKeyMismatch, HostKeyUnverified, LocalTarget, SSHConnectionError, SSHAuthFailed,
                      SSHTarget, _detect_container)


def _build_target(args):
    if args.target == "local":
        mode = args.scan_mode
        if mode == "auto":
            mode = "container" if _detect_container() else "host"
        return LocalTarget(root_prefix=args.root_prefix, scan_mode=mode)
    if not args.host or not args.user:
        raise SystemExit("--host and --user are required for ssh target")
    if not args.host_key:
        raise SystemExit("--host-key '<type> <base64>' is required: the host key must be pinned explicitly")
    key_type, key_b64 = args.host_key.split(None, 1)
    pkey = None
    password = None
    if args.key_file:
        import paramiko

        pkey = paramiko.Ed25519Key.from_private_key_file(os.path.expanduser(args.key_file)) \
            if "BEGIN OPENSSH PRIVATE KEY" in open(os.path.expanduser(args.key_file)).read(64) \
            else paramiko.RSAKey.from_private_key_file(os.path.expanduser(args.key_file))
    elif args.password_env:
        password = os.environ.get(args.password_env)
        if password is None:
            raise SystemExit(f"environment variable {args.password_env} is not set")
    else:
        password = getpass.getpass("SSH password: ")
    return SSHTarget.connect(host=args.host, port=args.port, username=args.user, password=password, pkey=pkey,
                             pinned_key_type=key_type, pinned_key_base64=key_b64,
                             connect_timeout=args.connect_timeout, command_timeout=args.command_timeout)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="securecheck-scanner", description="Read-only Linux security scanner")
    p.add_argument("--target", choices=["local", "ssh"], default="local")
    p.add_argument("--scan-mode", choices=["auto", "host", "container", "host-filesystem"], default="auto")
    p.add_argument("--root-prefix", default="/")
    p.add_argument("--host")
    p.add_argument("--port", type=int, default=22)
    p.add_argument("--user")
    p.add_argument("--key-file")
    p.add_argument("--password-env")
    p.add_argument("--host-key", help="pinned host key: '<type> <base64>' e.g. 'ssh-ed25519 AAAAC3...'")
    p.add_argument("--connect-timeout", type=float, default=10.0)
    p.add_argument("--command-timeout", type=float, default=15.0)
    p.add_argument("--categories", help="comma-separated: ssh,firewall,users,packages,services,files")
    p.add_argument("--rules-dir", help="load rules from this directory instead of the packaged ruleset")
    p.add_argument("--output", "-o", help="write JSON report to this path (default: stdout)")
    p.add_argument("--summary-only", action="store_true", help="print only the summary table")
    p.add_argument("--fail-on-fail", action="store_true", help="exit 2 if any rule FAILs")
    args = p.parse_args(argv)

    categories = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else None
    try:
        target = _build_target(args)
    except (HostKeyUnverified, HostKeyMismatch, SSHAuthFailed, SSHConnectionError) as exc:
        print(f"error: {getattr(exc, 'code', 'connection_failed')}: {exc}", file=sys.stderr)
        return 3
    try:
        report = run_scan(target, categories=categories, rules_dir=args.rules_dir)
    finally:
        target.close()

    s = report.summary
    print(f"SecureCheck scan of {report.target.label} (scope: {report.target.scan_scope})")
    print(f"  rules: {report.rules_total}  PASS={s.counts['PASS']} FAIL={s.counts['FAIL']} "
          f"UNKNOWN={s.counts['UNKNOWN']} ERROR={s.counts['ERROR']} NOT_APPLICABLE={s.counts['NOT_APPLICABLE']}")
    print(f"  score: {s.score if s.score is not None else 'n/a'}  coverage: {s.coverage if s.coverage is not None else 'n/a'}%")
    if not args.summary_only:
        for r in report.results:
            print(f"  [{r.status.value:<14}] {r.rule_id} {r.title}")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report_to_json(report))
        print(f"report written to {args.output}")
    elif args.summary_only:
        pass
    else:
        print(report_to_json(report))
    if args.fail_on_fail and s.counts["FAIL"] > 0:
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
