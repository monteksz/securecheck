"""Integration tests against the real local host and a host-filesystem fixture."""
from __future__ import annotations

import hashlib
import os
import stat as stat_mod

import pytest

from securecheck_scanner import LocalTarget, ReadOnlyViolation, Status, run_scan
from securecheck_scanner.report import report_to_dict
from securecheck_scanner.sshutil import probe_host_key
from securecheck_scanner.targets import SSHConnectionError, SSHTarget

WATCHED = ["/etc/passwd", "/etc/group", "/etc/os-release", "/etc/ssh/sshd_config",
           "/etc/hostname", "/etc/hosts"]


def _snapshot(paths):
    snap = {}
    for p in paths:
        try:
            st = os.lstat(p)
            with open(p, "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()
            snap[p] = (digest, st.st_mode, st.st_uid, st.st_mtime_ns, st.st_size)
        except OSError:
            snap[p] = None
    return snap


def test_full_local_scan_is_normalized_and_evidence_based():
    t = LocalTarget(scan_mode="container")
    assert t.info.scan_scope == "container" and t.info.is_container is True
    assert any("container" in n for n in t.info.notes)
    report = run_scan(t)
    assert report.rules_total == 27
    assert len(report.results) == 27
    assert report.target.scan_scope == "container"
    assert report.duration_ms > 0
    valid = {s.value for s in Status}
    for r in report.results:
        assert r.status.value in valid
        assert r.rule_id and r.title and r.expected
        assert isinstance(r.evidence, list)
        if r.status in (Status.PASS, Status.FAIL):
            assert r.evidence, f"{r.rule_id} lacks evidence"
            assert all(e.source for e in r.evidence)
        if r.status is Status.ERROR:
            assert r.error
    s = report.summary
    assert s.counts["ERROR"] == 0, [r.error for r in report.results if r.status is Status.ERROR]
    assert s.score is not None and 0 <= s.score <= 100
    assert s.coverage is not None and 0 <= s.coverage <= 100
    # unknown/error are not passes
    assert s.counts["PASS"] + s.counts["FAIL"] + s.counts["UNKNOWN"] + s.counts["ERROR"] + \
        s.counts["NOT_APPLICABLE"] == 27


def test_local_scan_does_not_modify_the_host():
    paths = list(WATCHED)
    before = _snapshot(paths)
    t = LocalTarget(scan_mode="container")
    run_scan(t)
    after = _snapshot(paths)
    assert before == after, "a local scan changed file state on the host"


def test_local_target_refuses_mutating_commands_without_side_effects(tmp_path):
    t = LocalTarget(scan_mode="host")
    target_file = tmp_path / "sentinel"
    for argv in (["touch", str(target_file)], ["rm", "-rf", str(tmp_path)], ["systemctl", "restart", "ssh"],
                 ["useradd", "pwn"], ["chmod", "777", str(tmp_path)], ["apt", "install", "x"]):
        with pytest.raises(ReadOnlyViolation):
            t.run(argv)
    assert not target_file.exists()


def test_local_target_read_file_and_stat_path_safety():
    t = LocalTarget(scan_mode="host")
    assert t.read_file("/etc/../etc/passwd").error is not None
    assert t.read_file("etc/passwd").error is not None
    fr = t.read_file("/etc/passwd", max_bytes=32)
    assert fr.ok and fr.truncated and fr.bytes_read == 32
    st = t.stat("/etc/passwd")
    assert st.exists and st.is_file and st.uid == 0


def test_host_filesystem_mode_reads_only_under_prefix(tmp_path):
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc").joinpath("os-release").write_text('PRETTY_NAME="Fixture Linux"\nID=debian\n')
    (tmp_path / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/sh\n")
    (tmp_path / "etc/group").write_text("root:x:0:\nsudo:x:27:alice\n")
    (tmp_path / "etc/shadow").write_text("root:!:19000:0:99999:7:::\nalice::19000:0:99999:7:::\n")
    (tmp_path / "etc/ssh/sshd_config").write_text("PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\n"
                                                  "PermitEmptyPasswords no\nPermitUserEnvironment no\n"
                                                  "MaxAuthTries 3\nLoginGraceTime 30\n")
    t = LocalTarget(root_prefix=str(tmp_path), scan_mode="host-filesystem")
    assert t.info.scan_scope == "host-filesystem"
    assert t.info.os_pretty == "Fixture Linux"
    res = t.run(["systemctl", "list-units", "--type=service"])
    assert not res.ok and "host-filesystem" in (res.error or "")

    report = run_scan(t)
    by_id = {r.rule_id: r for r in report.results}
    # file-based rules evaluated against the fixture
    assert by_id["SSH-001"].status is Status.PASS
    assert by_id["SSH-002"].status is Status.PASS
    assert by_id["USR-001"].status is Status.PASS
    assert by_id["USR-002"].status is Status.FAIL          # alice has an empty password and /bin/sh
    assert by_id["SSH-008"].status is Status.UNKNOWN       # no host keys in fixture
    # command-based rules cannot run in this mode -> visible UNKNOWN / NOT_APPLICABLE, never PASS
    assert by_id["SVC-001"].status is Status.NOT_APPLICABLE
    assert by_id["FW-001"].status is Status.UNKNOWN
    assert by_id["PKG-003"].status is Status.UNKNOWN


def test_report_json_is_traceable():
    t = LocalTarget(scan_mode="container")
    data = report_to_dict(run_scan(t, categories=["ssh", "users"]))
    assert data["report_schema"] == "securecheck.scan-report/1"
    assert data["target"]["scan_scope"] == "container"
    for r in data["results"]:
        if r["status"] in ("PASS", "FAIL"):
            for ev in r["evidence"]:
                assert ev["source"], r["rule_id"]
                assert "excerpt" in ev and isinstance(ev["description"], str)


def test_ssh_target_connection_failures_are_typed():
    with pytest.raises(SSHConnectionError) as ei:
        SSHTarget.connect(host="127.0.0.1", port=1, username="nobody", password="x", connect_timeout=2)
    assert "connection failed" in str(ei.value) or "timed out" in str(ei.value)
    with pytest.raises(SSHConnectionError):
        probe_host_key("127.0.0.1", 1, timeout=2)
