"""Rule loader, read-only allowlist, engine and scoring tests."""
from __future__ import annotations

import json

import pytest

from securecheck_scanner import (CATEGORIES, ReadOnlyViolation, ScanCancelled, Status, allowed_binaries,
                                 assert_allowed, compute_summary, is_allowed_command, load_rules, run_scan,
                                 ruleset_hash)
from securecheck_scanner.loader import RuleLoadError
from securecheck_scanner.models import Rule, RuleResult, Severity, utcnow
from securecheck_scanner import registry
from securecheck_scanner.report import report_to_dict, report_to_json

from conftest import FakeTarget, cmd


# --------------------------------------------------------------------------- loader
def test_packaged_ruleset_loads(rules, rule_map):
    assert len(rules) >= 25
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids))
    assert set(r.category for r in rules) == set(CATEGORIES)
    for r in rules:
        assert r.schema_version == 1
        assert registry.get_handler(r.handler) is not None, r.id
        assert r.recommendation and r.expected and r.description
        assert r.platforms == ["linux"]


def test_ruleset_hash_is_stable(rules):
    assert ruleset_hash(rules) == ruleset_hash(load_rules())


def _write(tmp_path, text: str, name: str = "r.yaml"):
    (tmp_path / name).write_text(text, encoding="utf-8")


VALID = """
schema_version: 1
rules:
  - id: SSH-999
    name: A valid custom rule
    category: ssh
    severity: low
    description: A description long enough to pass validation.
    handler: ssh_root_login
    expected: something
    recommendation: do something
    platforms: [linux]
"""


def test_loader_accepts_valid_custom_ruleset(tmp_path):
    _write(tmp_path, VALID)
    rules = load_rules(tmp_path)
    assert [r.id for r in rules] == ["SSH-999"]
    assert rules[0].source_file == "r.yaml"


@pytest.mark.parametrize("replacement", [
    ("handler: ssh_root_login", "handler: os_system"),
    ("severity: low", "severity: catastrophic"),
    ("category: ssh", "category: kernel"),
    ("platforms: [linux]", "platforms: [windows]"),
    ("schema_version: 1", "schema_version: 2"),
    ("id: SSH-999", "id: not-a-rule-id"),
    ("platforms: [linux]", "platforms: [linux]\n    extra_field: 1"),
])
def test_loader_rejects_malformed_rules(tmp_path, replacement):
    text = VALID.replace(replacement[0], replacement[1])
    _write(tmp_path, text)
    with pytest.raises(RuleLoadError):
        load_rules(tmp_path)


def test_loader_rejects_duplicate_ids(tmp_path):
    text = VALID + """
  - id: SSH-999
    name: Duplicate rule id
    category: ssh
    severity: low
    description: Another description long enough to validate.
    handler: ssh_root_login
    platforms: [linux]
"""
    _write(tmp_path, text)
    with pytest.raises(RuleLoadError, match="duplicate rule id"):
        load_rules(tmp_path)


def test_loader_rejects_duplicate_across_files_and_malformed_yaml(tmp_path):
    _write(tmp_path, VALID, "a.yaml")
    _write(tmp_path, VALID, "b.yaml")
    with pytest.raises(RuleLoadError, match="duplicate rule id"):
        load_rules(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    _write(other, "schema_version: 1\nrules: [unclosed")
    with pytest.raises(RuleLoadError, match="YAML parse error"):
        load_rules(other)


def test_loader_rejects_missing_or_empty_dir(tmp_path):
    with pytest.raises(RuleLoadError):
        load_rules(tmp_path)
    with pytest.raises(RuleLoadError):
        load_rules(tmp_path / "does-not-exist")


def test_yaml_handler_is_only_a_name_not_code(tmp_path):
    text = VALID.replace("handler: ssh_root_login", "handler: \"__import__('os').system\"")
    _write(tmp_path, text)
    with pytest.raises(RuleLoadError):
        load_rules(tmp_path)


# --------------------------------------------------------------------------- readonly allowlist
@pytest.mark.parametrize("argv", [
    ["sshd", "-T"], ["sshd", "-G"],
    ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--plain", "--no-legend"],
    ["systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend", "--all"],
    ["systemctl", "is-enabled", "ufw.service"],
    ["systemctl", "is-active", "ssh.service"],
    ["systemctl", "show", "sshd.service"],
    ["ufw", "status", "verbose"],
    ["firewall-cmd", "--state"],
    ["firewall-cmd", "--list-all"],
    ["nft", "list", "ruleset"],
    ["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Status}\\n"],
    ["apt", "list", "--upgradable"],
    ["rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\\n"],
    ["dnf", "-q", "check-update", "--cacheonly"],
    ["dnf", "-q", "updateinfo", "list", "--security", "--cacheonly"],
    ["apk", "info", "-v"],
    ["ss", "-tulpn"],
    ["uname", "-a"],
    ["/usr/sbin/sshd", "-T"],
])
def test_allowed_readonly_commands(argv):
    assert is_allowed_command(argv), argv
    assert_allowed(argv)


@pytest.mark.parametrize("argv", [
    [], [""], ["rm", "-rf", "/"], ["systemctl", "restart", "ssh"], ["systemctl", "stop", "ufw"],
    ["systemctl", "disable", "ufw"], ["systemctl", "enable", "ufw"], ["systemctl", "daemon-reload"],
    ["systemctl", "edit", "ufw"], ["apt", "install", "nginx"], ["apt-get", "upgrade"],
    ["apt-get", "-y", "remove", "ufw"], ["dnf", "install", "x"], ["dnf", "upgrade"], ["yum", "erase", "x"],
    ["useradd", "bob"], ["usermod", "-aG", "sudo", "bob"], ["passwd", "root"], ["chmod", "777", "/etc/passwd"],
    ["chown", "bob", "/etc/shadow"], ["sh", "-c", "id"], ["bash", "-c", "rm -rf /"], ["python3", "-c", "print(1)"],
    ["nft", "flush", "ruleset"], ["nft", "add", "table", "inet", "x"], ["nft", "delete", "table", "inet", "x"],
    ["ufw", "enable"], ["ufw", "allow", "22"], ["ufw", "reset"], ["firewall-cmd", "--reload"],
    ["firewall-cmd", "--add-port=22/tcp"], ["dpkg", "--configure", "-a"], ["dpkg", "-i", "x.deb"],
    ["sed", "-i", "s/a/b/", "/etc/passwd"], ["tee", "/etc/x"], ["touch", "/tmp/x"], ["cp", "a", "b"],
    ["systemctl", "list-units; rm -rf /"], ["systemctl", "list-units", "\nrm"], ["rpm", "-e", "x"],
    ["apk", "add", "x"], ["sshd", "-t"], ["sshd", "-T", "-f", "/tmp/x"], ["install", "-m", "4755", "x", "/y"],
])
def test_mutating_or_unknown_commands_are_rejected(argv):
    assert not is_allowed_command(argv), argv
    with pytest.raises(ReadOnlyViolation):
        assert_allowed(argv)


def test_allowlist_is_small_and_explicit():
    assert set(allowed_binaries()) == {
        "apk", "apt", "apt-get", "dnf", "dpkg-query", "firewall-cmd", "nft", "rpm", "ss", "sshd",
        "systemctl", "ufw", "uname", "yum",
    }


def test_local_target_rejects_before_execution(tmp_path):
    import securecheck_scanner.targets as tgt

    t = tgt.LocalTarget()
    sentinel = tmp_path / "must-not-exist"
    with pytest.raises(ReadOnlyViolation):
        t.run(["touch", str(sentinel)])
    with pytest.raises(ReadOnlyViolation):
        t.run(["rm", "-rf", str(tmp_path)])
    assert not sentinel.exists()


# --------------------------------------------------------------------------- scoring
def _res(rule_id, status, severity):
    return RuleResult(rule_id=rule_id, rule_name=rule_id, category="ssh", severity=severity, status=status,
                      title=rule_id, description="d", expected="e", actual="a", checked_at=utcnow())


def test_score_all_pass():
    s = compute_summary([_res("A-1", Status.PASS, Severity.high), _res("A-2", Status.PASS, Severity.low)])
    assert s.score == 100.0 and s.coverage == 100.0
    assert s.weighted_total == 7 and s.weighted_passed == 7


def test_score_weights_by_severity():
    s = compute_summary([
        _res("A-1", Status.PASS, Severity.high),     # 6
        _res("A-2", Status.FAIL, Severity.critical),  # 10
        _res("A-3", Status.FAIL, Severity.low),       # 1
    ])
    assert s.weighted_total == 17 and s.weighted_passed == 6
    assert s.score == round(100 * 6 / 17, 1)
    assert s.coverage == 100.0


def test_unknown_and_error_never_count_as_pass():
    s = compute_summary([
        _res("A-1", Status.PASS, Severity.high),
        _res("A-2", Status.UNKNOWN, Severity.critical),
        _res("A-3", Status.ERROR, Severity.high),
    ])
    assert s.score == 100.0          # score is over decisively evaluated rules only
    assert s.coverage == round(100 * 1 / 3, 1)  # ...and coverage exposes the gap
    assert s.counts["UNKNOWN"] == 1 and s.counts["ERROR"] == 1
    assert s.weighted_total == 6


def test_not_applicable_and_info_are_excluded():
    s = compute_summary([
        _res("A-1", Status.PASS, Severity.medium),
        _res("A-2", Status.NOT_APPLICABLE, Severity.high),
        _res("A-3", Status.FAIL, Severity.info),
    ])
    assert s.score == 100.0
    assert s.coverage == 100.0
    assert s.applicable_rules == 2
    assert s.counts["NOT_APPLICABLE"] == 1


def test_no_decisive_rules_gives_null_score():
    s = compute_summary([_res("A-1", Status.UNKNOWN, Severity.high), _res("A-2", Status.NOT_APPLICABLE, Severity.low)])
    assert s.score is None and s.coverage == 0.0
    empty = compute_summary([])
    assert empty.score is None and empty.coverage is None
    assert "weights" in empty.model_dump() and "formula" in empty.model_dump()


def test_summary_documents_formula_and_weights():
    s = compute_summary([_res("A-1", Status.PASS, Severity.high)])
    assert s.weights == {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
    assert "score = 100" in s.formula and "coverage" in s.formula
    assert "does not mean the target is secure" in s.note


# --------------------------------------------------------------------------- engine
def test_engine_runs_categories_filter(rules):
    t = FakeTarget(files={"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
                          "/etc/group": "root:x:0:\n", "/etc/ssh/sshd_config": "PermitRootLogin no\n"})
    report = run_scan(t, categories=["users"], rules=rules)
    assert {r.category for r in report.results} == {"users"}
    assert report.rules_total == 4
    assert report.categories == ["users"]


def test_engine_rejects_unknown_category(rules):
    with pytest.raises(ValueError):
        run_scan(FakeTarget(), categories=["kernel"], rules=rules)


def test_engine_skips_disabled_rules(rules):
    disabled = [r.model_copy(update={"enabled": False}) if r.id == "SSH-001" else r for r in rules]
    t = FakeTarget(files={"/etc/ssh/sshd_config": "PermitRootLogin yes\n"})
    report = run_scan(t, categories=["ssh"], rules=disabled)
    assert "SSH-001" not in [r.rule_id for r in report.results]
    assert report.rules_total == len([r for r in rules if r.category == "ssh" and r.id != "SSH-001"])


def test_engine_progress_and_cancel(rules):
    seen = []

    def progress(executed, total, rule_id):
        seen.append((executed, total, rule_id))
        return executed < 2

    t = FakeTarget(files={"/etc/ssh/sshd_config": "PermitRootLogin no\n"})
    with pytest.raises(ScanCancelled) as ei:
        run_scan(t, categories=["ssh"], rules=rules, progress=progress)
    assert [x[0] for x in seen] == [1, 2]
    assert seen[0][1] == 11
    assert len(ei.value.results) == 2 and ei.value.total == 11


def test_engine_handler_exception_becomes_error(rules):
    def boom(rule, obs, ctx):
        raise RuntimeError("handler exploded with secret=topsecret123")

    name = "test_boom_handler"
    registry.HANDLERS[name] = boom
    try:
        rule = Rule(id="SSH-900", name="Boom rule", category="ssh", severity="high", description="explodes",
                    handler=name, expected="n/a", recommendation="n/a", platforms=["linux"])
        report = run_scan(FakeTarget(), rules=[rule])
    finally:
        registry.HANDLERS.pop(name, None)
    assert report.results[0].status is Status.ERROR
    assert "RuntimeError" in report.results[0].error
    assert "topsecret123" not in json.dumps(report_to_dict(report))


def test_engine_collector_exception_becomes_error_for_category(rules):
    class BrokenTarget(FakeTarget):
        def read_file(self, path, max_bytes=524288):
            raise RuntimeError("collector I/O exploded")

    report = run_scan(BrokenTarget(), categories=["users"], rules=rules)
    assert report.results and all(r.status is Status.ERROR for r in report.results)
    assert "collector error" in (report.results[0].error or "")
    assert report.summary.score is None


def test_engine_result_shape_and_evidence_traceability(rules):
    t = FakeTarget(
        files={"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
               "/etc/group": "sudo:x:27:root\n"},
        stats={"/etc/shadow": __import__("securecheck_scanner.targets", fromlist=["StatInfo"]).StatInfo(
            path="/etc/shadow", exists=True, mode=0o100640, uid=0, gid=42, is_file=True)},
    )
    report = run_scan(t, categories=["users"], rules=rules)
    for r in report.results:
        assert r.checked_at.tzinfo is not None
        assert r.title == r.rule_name
        assert r.weight in (0, 1, 3, 6, 10)
        if r.status in (Status.PASS, Status.FAIL):
            assert r.evidence, f"{r.rule_id} has no evidence"
            for ev in r.evidence:
                assert ev.source, f"{r.rule_id} evidence missing source"
    data = report_to_dict(report)
    assert data["report_schema"] == "securecheck.scan-report/1"
    assert data["summary"]["counts"]["PASS"] >= 1
    json.loads(report_to_json(report))  # serializable


def test_fake_target_never_executes_disallowed_command():
    t = FakeTarget()
    with pytest.raises(ReadOnlyViolation):
        t.run(["systemctl", "restart", "ssh"])
    assert t.runs == []
