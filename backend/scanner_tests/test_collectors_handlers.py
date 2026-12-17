"""Collector and handler behaviour tests using deterministic fake targets."""
from __future__ import annotations

import json

from securecheck_scanner import Status, run_scan
from securecheck_scanner.collectors import firewall, packages, services, ssh as sshc, users as usersc
from securecheck_scanner.targets import DirEntry, StatInfo

from conftest import FakeTarget, cmd


def _res(report, rule_id):
    return next(r for r in report.results if r.rule_id == rule_id)


def _sshd_dir(keys: dict[str, int] | None = None):
    entries = []
    for name, mode in (keys or {"ssh_host_ed25519_key": 0o100600, "ssh_host_rsa_key": 0o100600}).items():
        entries.append(DirEntry(name=name, mode=mode, uid=0, gid=0, is_file=True))
    return {"/etc/ssh": entries}


# --------------------------------------------------------------------------- ssh collector
def test_ssh_effective_config_from_sshd_T(rules):
    out = ("permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\n"
           "permitemptypasswords no\nx11forwarding no\nmaxauthtries 3\nlogingracetime 30\n"
           "permituserenvironment no\n")
    t = FakeTarget(files={"/etc/ssh/sshd_config": "PermitRootLogin yes\n"},
                   cmds={"sshd -T": cmd("sshd -T", out)}, dirs=_sshd_dir())
    obs = sshc.collect_ssh(t)
    assert obs.fact("effective_mode").value == "sshd -T"
    assert obs.fact("permit_root_login").value == "no"
    assert obs.fact("password_authentication").value is False
    assert obs.fact("max_auth_tries").value == 3
    report = run_scan(t, categories=["ssh"], rules=rules)
    assert _res(report, "SSH-001").status is Status.PASS     # effective config wins over the raw line
    assert _res(report, "SSH-002").status is Status.PASS
    assert _res(report, "SSH-005").status is Status.PASS


def test_ssh_falls_back_to_parsed_config_with_includes_and_defaults(rules):
    t = FakeTarget(
        files={
            "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n"
                                    "PasswordAuthentication no\nX11Forwarding no\n"
                                    "PermitEmptyPasswords no\nPermitUserEnvironment no\n"
                                    "MaxAuthTries 4\nLoginGraceTime 30\n",
            "/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication yes\n",
        },
        cmds={"sshd -T": cmd("sshd -T", "", "sshd: no hostkeys available -- exiting.", rc=1),
              "sshd -G": cmd("sshd -G", "", "sshd: illegal option -- G", rc=1)},
        dirs={**_sshd_dir(), "/etc/ssh/sshd_config.d": [DirEntry(name="50-cloud.conf", mode=0o100644, is_file=True)]},
    )
    obs = sshc.collect_ssh(t)
    assert obs.fact("effective_mode").value == "parsed"
    # first value encountered wins, and Include is processed at its position
    assert obs.fact("password_authentication").value is True
    assert obs.fact("permit_root_login").value == "no"
    assert obs.fact("permit_authentication" if False else "pubkey_authentication").value is True  # default
    assert obs.fact("pubkey_authentication").source == "OpenSSH default"
    assert any("parsed" in n for n in obs.notes)
    report = run_scan(t, categories=["ssh"], rules=rules)
    assert _res(report, "SSH-002").status is Status.FAIL
    assert _res(report, "SSH-001").status is Status.PASS
    assert "50-cloud.conf" in _res(report, "SSH-002").evidence[0].source


def test_ssh_match_block_makes_unset_keywords_unknown(rules):
    t = FakeTarget(
        files={"/etc/ssh/sshd_config": "PasswordAuthentication no\nMatch User bob\n  PermitRootLogin yes\n"},
        cmds={"sshd -T": cmd("sshd -T", "", "no hostkeys available", rc=1),
              "sshd -G": cmd("sshd -G", "", "illegal option", rc=1)},
        dirs=_sshd_dir(),
    )
    obs = sshc.collect_ssh(t)
    assert obs.fact("match_blocks").value is True
    assert obs.fact("password_authentication").value is False       # set before Match
    assert obs.fact("permit_root_login").unavailable is not None     # only inside Match -> unresolved
    report = run_scan(t, categories=["ssh"], rules=rules)
    assert _res(report, "SSH-001").status is Status.UNKNOWN
    assert _res(report, "SSH-002").status is Status.PASS


def test_ssh_missing_config_is_unknown_not_pass(rules):
    t = FakeTarget(cmds={"sshd -T": cmd("sshd -T", "", "command not found", rc=127)})
    report = run_scan(t, categories=["ssh"], rules=rules)
    assert all(r.status is Status.UNKNOWN for r in report.results)


def test_ssh_host_key_permissions(rules):
    bad = FakeTarget(files={"/etc/ssh/sshd_config": "PermitRootLogin no\n"},
                     cmds={"sshd -T": cmd("sshd -T", "permitrootlogin no\n")},
                     dirs=_sshd_dir({"ssh_host_ed25519_key": 0o100644}))
    report = run_scan(bad, categories=["ssh"], rules=rules)
    assert _res(report, "SSH-008").status is Status.FAIL
    ok = FakeTarget(cmds={"sshd -T": cmd("sshd -T", "permitrootlogin no\n")},
                    dirs=_sshd_dir({"ssh_host_ed25519_key": 0o100400}))
    assert _res(run_scan(ok, categories=["ssh"], rules=rules), "SSH-008").status is Status.PASS


def test_sshd_config_permissions(rules):
    t = FakeTarget(cmds={"sshd -T": cmd("sshd -T", "permitrootlogin no\n")}, dirs=_sshd_dir(),
                   stats={"/etc/ssh/sshd_config": StatInfo(path="/etc/ssh/sshd_config", exists=True,
                                                           mode=0o100666, uid=0, is_file=True)})
    assert _res(run_scan(t, categories=["ssh"], rules=rules), "SSH-009").status is Status.FAIL


# --------------------------------------------------------------------------- firewall
UFW_ACTIVE = ("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
              "New profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n"
              "22/tcp                     ALLOW IN    Anywhere\n443/tcp                    ALLOW IN    Anywhere\n")


def _fw_cmds(ufw=None, fw_state=None, nft=None, boot=None):
    cmds = {}
    if ufw is not None:
        cmds["ufw status verbose"] = ufw
    if fw_state is not None:
        cmds["firewall-cmd --state"] = fw_state
    if nft is not None:
        cmds["nft list ruleset"] = nft
    if boot is not None:
        cmds["systemctl is-enabled ufw.service"] = boot
    return cmds


def test_firewall_ufw_active_and_default_deny(rules):
    t = FakeTarget(cmds=_fw_cmds(ufw=cmd("ufw status verbose", UFW_ACTIVE),
                                 boot=cmd("systemctl is-enabled ufw.service", "enabled\n")))
    obs = firewall.collect_firewall(t)
    assert obs.fact("primary_backend").value == "ufw"
    assert obs.fact("default_incoming").value == "deny"
    report = run_scan(t, categories=["firewall"], rules=rules)
    assert _res(report, "FW-001").status is Status.PASS
    assert _res(report, "FW-002").status is Status.PASS
    assert _res(report, "FW-003").status is Status.PASS
    assert _res(report, "FW-002").evidence[0].source == "ufw status verbose"
    assert "deny" in _res(report, "FW-002").evidence[0].excerpt


def test_firewall_ufw_inactive_is_fail_not_unknown(rules):
    inactive = cmd("ufw status verbose", "Status: inactive\n")
    t = FakeTarget(cmds=_fw_cmds(ufw=inactive,
                                 fw_state=cmd("firewall-cmd --state", "not running\n", rc=252),
                                 nft=cmd("nft list ruleset", "")))
    report = run_scan(t, categories=["firewall"], rules=rules)
    assert _res(report, "FW-001").status is Status.FAIL
    assert _res(report, "FW-002").status is Status.NOT_APPLICABLE
    assert _res(report, "FW-003").status is Status.NOT_APPLICABLE


def test_firewall_no_tools_is_unknown(rules):
    t = FakeTarget()
    report = run_scan(t, categories=["firewall"], rules=rules)
    assert _res(report, "FW-001").status is Status.UNKNOWN
    assert "no supported firewall" in _res(report, "FW-001").actual


def test_firewall_nftables_ruleset_policy(rules):
    ruleset = ("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
               "\t\tct state established,related accept\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n")
    t = FakeTarget(cmds=_fw_cmds(nft=cmd("nft list ruleset", ruleset),
                                 boot=cmd("systemctl is-enabled ufw.service", "enabled\n")))
    # make ufw/firewalld "not installed"
    t.cmds["ufw status verbose"] = cmd("ufw status verbose", "", "ufw: command not found", rc=127)
    t.cmds["firewall-cmd --state"] = cmd("firewall-cmd --state", "", "command not found", rc=127)
    t.cmds["systemctl is-enabled nftables.service"] = cmd("systemctl is-enabled nftables.service", "enabled\n")
    obs = firewall.collect_firewall(t)
    assert obs.fact("primary_backend").value == "nftables"
    assert obs.fact("default_incoming").value == "deny"
    report = run_scan(t, categories=["firewall"], rules=rules)
    assert _res(report, "FW-001").status is Status.PASS
    assert _res(report, "FW-002").status is Status.PASS


def test_firewall_permission_denied_is_unknown(rules):
    t = FakeTarget(cmds=_fw_cmds(
        ufw=cmd("ufw status verbose", "", "ERROR: You need to be root to run this script", rc=1),
        fw_state=cmd("firewall-cmd --state", "", "command not found", rc=127),
        nft=cmd("nft list ruleset", "", "Operation not permitted", rc=1)))
    report = run_scan(t, categories=["firewall"], rules=rules)
    assert _res(report, "FW-001").status is Status.UNKNOWN


# --------------------------------------------------------------------------- users
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
          "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")
SHADOW = "root:$6$saltsalt$HASHHASHHASH:19000:0:99999:7:::\nalice::19000:0:99999:7:::\nnobody::19000:0:99999:7:::\n"


def test_users_uid_zero_duplicate(rules):
    t = FakeTarget(files={"/etc/passwd": PASSWD + "toor:x:0:0::/root:/bin/bash\n"})
    report = run_scan(t, categories=["users"], rules=rules)
    r = _res(report, "USR-001")
    assert r.status is Status.FAIL and "toor" in r.actual


def test_users_empty_password_only_for_login_accounts(rules):
    t = FakeTarget(files={"/etc/passwd": PASSWD, "/etc/shadow": SHADOW, "/etc/group": "sudo:x:27:alice\n"})
    obs = usersc.collect_users(t)
    report = run_scan(t, categories=["users"], rules=rules)
    r = _res(report, "USR-002")
    assert r.status is Status.FAIL
    assert "alice" in r.actual and "nobody" not in r.actual
    blob = json.dumps(report.model_dump(mode="json"))
    assert "HASHHASHHASH" not in blob and "saltsalt" not in blob and "$6$" not in blob
    assert obs.fact("shadow_entries").raw.find("$6$") == -1


def test_users_shadow_unreadable_is_unknown(rules):
    t = FakeTarget(files={"/etc/passwd": PASSWD}, cmds={})
    t.read_file = lambda path, max_bytes=524288: __import__(
        "securecheck_scanner.targets", fromlist=["FileRead"]).FileRead(path=path, error="permission denied") \
        if path == "/etc/shadow" else FakeTarget.read_file(t, path, max_bytes)
    report = run_scan(t, categories=["users"], rules=rules)
    r = _res(report, "USR-002")
    assert r.status is Status.UNKNOWN and "permission denied" in r.actual


def test_users_privileged_groups_and_sudoers(rules):
    t = FakeTarget(files={
        "/etc/passwd": PASSWD, "/etc/group": "sudo:x:27:alice,bob\nwheel:x:10:alice\n",
        "/etc/sudoers": "Defaults env_reset\n%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n# root ALL=(ALL) NOPASSWD: ALL\n",
    }, dirs={"/etc/sudoers.d": [DirEntry(name="90-cloud", mode=0o100440, uid=0, gid=0, is_file=True)]})
    t.files["/etc/sudoers.d/90-cloud"] = "alice ALL=(ALL) NOPASSWD: /usr/bin/id\n"
    report = run_scan(t, categories=["users"], rules=rules)
    assert _res(report, "USR-003").status is Status.FAIL
    r = _res(report, "USR-004")
    assert r.status is Status.FAIL and r.evidence[0].excerpt.count("NOPASSWD") == 2
    assert "90-cloud" in r.evidence[0].excerpt


# --------------------------------------------------------------------------- packages
APT_UPDATES = ("Listing... Done\nopenssl/noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\n"
               "vim/noble-updates 2:9.1.0016-1ubuntu7.5 amd64 [upgradable from: 2:9.1.0016-1ubuntu7]\n")


def test_packages_security_updates_flagged_and_general_separate(rules):
    t = FakeTarget(
        files={"/etc/os-release": 'PRETTY_NAME="Ubuntu 24.04 LTS"\nID=ubuntu\nVERSION_ID="24.04"\n'},
        cmds={
            "dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n":
                cmd("dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n",
                    "openssl\t1.0\tinstall ok installed\nvim\t2.0\tinstall ok installed\n"),
            "apt list --upgradable": cmd("apt list --upgradable", APT_UPDATES,
                                         "WARNING: apt does not have a stable CLI interface.\n"),
        })
    report = run_scan(t, categories=["packages"], rules=rules)
    assert _res(report, "PKG-001").status is Status.PASS
    r = _res(report, "PKG-002")
    assert r.status is Status.FAIL
    assert "openssl" in r.actual and "vim" not in r.actual
    assert _res(report, "PKG-003").status is Status.PASS


def test_packages_no_security_updates_pass_with_general_available(rules):
    t = FakeTarget(
        files={"/etc/os-release": 'PRETTY_NAME="Ubuntu 24.04 LTS"\nID=ubuntu\n'},
        cmds={
            "dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n":
                cmd("dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n",
                    "vim\t2.0\tinstall ok installed\n"),
            "apt list --upgradable": cmd("apt list --upgradable",
                                         "Listing... Done\nvim/noble-updates 2:9.1 amd64 [upgradable from: 9.0]\n"),
        })
    r = _res(run_scan(t, categories=["packages"], rules=rules), "PKG-002")
    assert r.status is Status.PASS
    assert "general update" in r.actual


def test_packages_apt_unavailable_is_unknown(rules):
    t = FakeTarget(
        files={"/etc/os-release": "ID=ubuntu\n"},
        cmds={
            "dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n":
                cmd("dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n", "a\t1\tinstall ok installed\n"),
            "apt list --upgradable": cmd("apt list --upgradable", "", "E: Could not open lock", rc=100),
        })
    r = _res(run_scan(t, categories=["packages"], rules=rules), "PKG-002")
    assert r.status is Status.UNKNOWN


def test_packages_unsupported_distro_is_unknown_not_fail(rules):
    t = FakeTarget(
        files={"/etc/os-release": 'PRETTY_NAME="Alpine Linux v3.20"\nID=alpine\nVERSION_ID=3.20.0\n'},
        cmds={
            "dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n": cmd(
                "dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n", "", "not found", rc=127),
            "rpm -qa --qf %{NAME} %{VERSION}-%{RELEASE}\\n": cmd(
                "rpm -qa --qf %{NAME} %{VERSION}-%{RELEASE}\\n", "", "not found", rc=127),
            "apk info -v": cmd("apk info -v", "busybox-1.36.1-r29\nmusl-1.2.5-r0\n"),
            "apk version -l <": cmd("apk version -l <", "", "unable to select packages", rc=1),
        })
    report = run_scan(t, categories=["packages"], rules=rules)
    assert _res(report, "PKG-001").status is Status.PASS       # alpine is in the baseline (inventory only)
    assert _res(report, "PKG-003").status is Status.PASS
    assert _res(report, "PKG-002").status is Status.UNKNOWN


def test_packages_unsupported_manager_is_unknown_not_fail(rules):
    t = FakeTarget(files={"/etc/os-release": 'PRETTY_NAME="Arch Linux"\nID=arch\n'})
    report = run_scan(t, categories=["packages"], rules=rules)
    assert _res(report, "PKG-001").status is Status.UNKNOWN
    assert _res(report, "PKG-002").status is Status.NOT_APPLICABLE
    assert _res(report, "PKG-003").status is Status.UNKNOWN
    assert report.summary.counts["FAIL"] == 0


def test_packages_dnf_security_classification(rules):
    t = FakeTarget(
        files={"/etc/os-release": 'PRETTY_NAME="Rocky Linux 9.4"\nID="rocky"\n'},
        cmds={
            "dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n": cmd(
                "dpkg-query -W -f=${binary:Package}\t${Version}\t${Status}\\n", "", "not found", rc=127),
            "rpm -qa --qf %{NAME} %{VERSION}-%{RELEASE}\\n": cmd(
                "rpm -qa --qf %{NAME} %{VERSION}-%{RELEASE}\\n", "openssl 3.0\nbash 5.1\n"),
            "dnf -q check-update --cacheonly": cmd("dnf -q check-update --cacheonly",
                                                   "openssl.x86_64   3.0.7-27.el9   baseos-security\n", rc=100),
            "dnf -q updateinfo list --security --cacheonly": cmd("dnf -q updateinfo list --security --cacheonly",
                                                                 "RHSA-2024:1234 Important/Sec. openssl-3.0.7-27.el9.x86_64\n", rc=0),
        })
    report = run_scan(t, categories=["packages"], rules=rules)
    assert _res(report, "PKG-001").status is Status.PASS
    r = _res(report, "PKG-002")
    assert r.status is Status.FAIL and "openssl" in r.actual


# --------------------------------------------------------------------------- services
SYS_RUNNING = ("ssh.service loaded active running OpenBSD Secure Shell server\n"
               "auditd.service loaded active running Security Auditing Service\n"
               "vsftpd.service loaded active running vsftpd FTP server\n")
SYS_FAILED = "● nginx.service loaded failed failed A high performance web server\n"
SYS_UNIT_FILES = ("ssh.service enabled enabled\n"
                  "auditd.service enabled enabled\n"
                  "nginx.service enabled enabled\n"
                  "vsftpd.service disabled enabled\n")


def _svc_cmds(running=SYS_RUNNING, failed="", unit_files=SYS_UNIT_FILES):
    return {
        "systemctl list-units --type=service --state=running --no-pager --plain --no-legend":
            cmd("systemctl list-units --type=service --state=running --no-pager --plain --no-legend", running),
        "systemctl list-units --type=service --state=failed --no-pager --plain --no-legend":
            cmd("systemctl list-units --type=service --state=failed --no-pager --plain --no-legend", failed),
        "systemctl list-unit-files --type=service --no-pager --no-legend --all":
            cmd("systemctl list-unit-files --type=service --no-pager --no-legend --all", unit_files),
    }


def test_services_rules_on_systemd_target(rules):
    t = FakeTarget(cmds=_svc_cmds(failed=SYS_FAILED))
    report = run_scan(t, categories=["services"], rules=rules)
    assert _res(report, "SVC-001").status is Status.FAIL and "nginx" in _res(report, "SVC-001").actual
    assert _res(report, "SVC-002").status is Status.PASS
    assert _res(report, "SVC-003").status is Status.FAIL and "vsftpd" in _res(report, "SVC-003").actual
    assert _res(report, "SVC-004").status is Status.PASS


def test_services_clean_target(rules):
    clean = ("ssh.service loaded active running OpenBSD Secure Shell server\n"
             "auditd.service loaded active running Security Auditing Service\n")
    t = FakeTarget(cmds=_svc_cmds(running=clean, unit_files="ssh.service enabled\n"))
    report = run_scan(t, categories=["services"], rules=rules)
    assert [r.status for r in report.results] == [Status.PASS] * 4


def test_services_non_systemd_target_is_not_applicable(rules):
    shim = ('\n"systemd" is not running in this container due to its overhead.\n'
            'Use the "service" command to start services instead.\n')
    t = FakeTarget(cmds={
        "systemctl list-units --type=service --state=running --no-pager --plain --no-legend":
            cmd("systemctl list-units --type=service --state=running --no-pager --plain --no-legend", shim)})
    report = run_scan(t, categories=["services"], rules=rules)
    assert all(r.status is Status.NOT_APPLICABLE for r in report.results)


def test_services_auditd_inactive_and_missing(rules):
    running = "ssh.service loaded active running OpenBSD Secure Shell server\n"
    t = FakeTarget(cmds=_svc_cmds(running=running, unit_files="ssh.service enabled\nauditd.service disabled\n"))
    r = _res(run_scan(t, categories=["services"], rules=rules), "SVC-004")
    assert r.status is Status.FAIL and "installed but not running" in r.actual
    t2 = FakeTarget(cmds=_svc_cmds(running=running, unit_files="ssh.service enabled\n"))
    r2 = _res(run_scan(t2, categories=["services"], rules=rules), "SVC-004")
    assert r2.status is Status.FAIL and "not installed" in r2.actual


# --------------------------------------------------------------------------- files
def _stat(path, mode, uid=0):
    return StatInfo(path=path, exists=True, mode=mode | 0o100000, uid=uid, gid=0, is_file=True)


SAFE_STATS = {
    "/etc/passwd": _stat("/etc/passwd", 0o644), "/etc/group": _stat("/etc/group", 0o644),
    "/etc/shadow": _stat("/etc/shadow", 0o640), "/etc/gshadow": _stat("/etc/gshadow", 0o640),
    "/etc/sudoers": _stat("/etc/sudoers", 0o440), "/etc/ssh/sshd_config": _stat("/etc/ssh/sshd_config", 0o644),
}


def test_files_sensitive_permissions(rules):
    t = FakeTarget(stats=SAFE_STATS)
    r = _res(run_scan(t, categories=["files"], rules=rules), "PERM-001")
    assert r.status is Status.PASS
    bad = dict(SAFE_STATS)
    bad["/etc/shadow"] = _stat("/etc/shadow", 0o644)
    r2 = _res(run_scan(FakeTarget(stats=bad), categories=["files"], rules=rules), "PERM-001")
    assert r2.status is Status.FAIL and "/etc/shadow" in r2.actual
    bad2 = dict(SAFE_STATS)
    bad2["/etc/ssh/sshd_config"] = _stat("/etc/ssh/sshd_config", 0o664, uid=1000)
    r3 = _res(run_scan(FakeTarget(stats=bad2), categories=["files"], rules=rules), "PERM-001")
    assert r3.status is Status.FAIL


def test_files_world_writable_scan_bounded(rules):
    dirs = {
        "/etc": [DirEntry(name="good.conf", mode=0o100644, uid=0, gid=0, is_file=True),
                 DirEntry(name="bad.conf", mode=0o100666, uid=0, gid=0, is_file=True),
                 DirEntry(name="link", mode=0o120777, uid=0, gid=0, is_symlink=True),
                 DirEntry(name="sub", mode=0o040755, uid=0, is_dir=True)],
        "/etc/sub": [DirEntry(name="nested.sh", mode=0o100777, uid=0, gid=0, is_file=True)],
    }
    t = FakeTarget(dirs=dirs)
    r = _res(run_scan(t, categories=["files"], rules=rules), "PERM-002")
    assert r.status is Status.FAIL
    assert "bad.conf" in r.actual and "nested.sh" in r.actual
    assert "link" not in r.actual
    assert "truncated=False" in r.evidence[0].excerpt or "truncated" in r.evidence[0].excerpt


def test_files_world_writable_clean(rules):
    dirs = {"/etc": [DirEntry(name="ok.conf", mode=0o100644, uid=0, gid=0, is_file=True)]}
    r = _res(run_scan(FakeTarget(dirs=dirs), categories=["files"], rules=rules), "PERM-002")
    assert r.status is Status.PASS


def test_files_world_writable_unreadable_roots_is_unknown(rules):
    r = _res(run_scan(FakeTarget(), categories=["files"], rules=rules), "PERM-002")
    assert r.status is Status.UNKNOWN


# --------------------------------------------------------------------------- sanitize
def test_sanitize_redacts_secrets():
    from securecheck_scanner.sanitize import sanitize_text

    assert "REDACTED" in sanitize_text("password=hunter2")
    assert "hunter2" not in sanitize_text("password=hunter2")
    red = sanitize_text("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYBODY\n-----END OPENSSH PRIVATE KEY-----")
    assert "SECRETKEYBODY" not in red and "-----BEGIN" not in red
    assert "REDACTED PRIVATE KEY" in sanitize_text("-----BEGIN RSA PRIVATE KEY-----\nabc")
    assert "ghp_secret" not in sanitize_text("Authorization: Bearer ghp_secretsecret123")
    assert "user:pass@host" not in sanitize_text("postgres://user:pass@host/db")
    long = sanitize_text("x" * 1000)
    assert len(long) <= 400
